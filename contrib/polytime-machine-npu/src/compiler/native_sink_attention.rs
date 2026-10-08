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
//! moves the selected slices by source-indirect transfers of up to 32 rows
//! ([`crate::compiler::native_copy::emit_indexed_rows`]). The exponential is
//! [`native_core::exp8`].
//!
//! Calls of many query rows within [`TENSOR_COLUMNS`] take the tensor-unit
//! path ([`tensor_attention`]): `K·Qᵀ` and `P·V` on the embedded matrix
//! body, the softmax with sinks on the core.

use polyasm_format::executable::Opcode;

use crate::compiler::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
    native_core::{self, ELEMENTWISE_EXP, exp8, three, widen},
    native_matmul::{self, MatmulArguments, MatmulPlan, MatrixOutput},
    native_moe::{
        copy, guest, ldp_q_post, ldr_q, ldr_q_post, narrow, round_bf16,
        splat_register, str_q_post, vector_constants,
    },
    native_probe::{
        CASE_LIMIT, Generator, Probe, bf16_bits, bf16_round, bf16_value,
        reached_opcodes, run_case, signature,
    },
};
use crate::consts::compiler::native_sink_attention::{
    ACC, DEN, EMPTY_SLOT, L_ARENA, L_B, L_CHUNKS, L_CW, L_D, L_FAST, L_G,
    L_GATHER, L_GCOUNT, L_GPTR, L_GROUP, L_HIGH, L_K, L_KEYS, L_KV, L_KVH,
    L_LINE, L_LOW, L_M, L_MASK, L_MPTR, L_NSEL, L_ORIGIN, L_OUTPUT, L_QH, L_QN,
    L_QPTR, L_QUARTER, L_QUERY, L_QUERY_BYTES, L_ROW_BYTES, L_SCALE, L_SEQ,
    L_SINGLE, L_SINKS, L_SLICE, L_SPTR, L_T_MASK, L_T_PHASE, L_T_RF, L_T_ROWS,
    L_T_SINKS, L_T_T0, L_T_TOKEN, L_VALUES, L_W, L_WORKSPACE, LANES,
    LINE_BYTES, LOCALS, MAX_HEADS, MAX_WIDTH, PEAK, QSAVE, QUAD_ACC, QUAD_KEYS,
    QUAD_LOADS, QUAD_POINTERS, SCALE, SINK, TENSOR_COLUMNS, TENSOR_MIN_ROWS,
    TOKEN_BATCH, U_BUILD, U_MASK, U_PROBABILITIES, U_ROWS, U_SCORES, U_SUMS,
    U_VSTAGE, UNION_BYTES,
};
pub use crate::consts::compiler::native_sink_attention::{CHUNK, PHASE_NAMES};
const _: () =
    assert!(TENSOR_COLUMNS * TOKEN_BATCH * 32 <= U_PROBABILITIES - U_SCORES);
const _: () = assert!(
    TOKEN_BATCH * LANES * TENSOR_COLUMNS * 2 <= U_MASK - U_PROBABILITIES
);
const _: () =
    assert!(U_MASK + TOKEN_BATCH * TENSOR_COLUMNS + 64 <= UNION_BYTES);
const _: () = assert!(TOKEN_BATCH * LANES * MAX_WIDTH * 4 <= U_ROWS);
const _: () = assert!(U_ROWS + TOKEN_BATCH * LINE_BYTES <= UNION_BYTES);

/// Compile-time bound of one attention body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AttentionPlan {
    /// Largest mask width M of any call; sizes the score workspace.
    pub max_columns: u64,
    /// Address of `{count, ticks}` pairs both paths add their phases to:
    /// [`PHASE_NAMES`] in order. The line path counts its staging as setup,
    /// its cache row gathers as operands, the weights and denominator as
    /// softmax and the output rows as output.
    pub phases: Option<u64>,
    /// Fewest query rows (a multiple of four) of a tensor-unit call.
    pub min_tensor_rows: u64,
}

impl Default for AttentionPlan {
    /// The GPT-OSS-120B context: 131072 positions.
    fn default() -> Self {
        Self {
            max_columns: 131_072,
            phases: None,
            min_tensor_rows: TENSOR_MIN_ROWS,
        }
    }
}

impl AttentionPlan {
    fn chunks(&self) -> u64 {
        self.max_columns.div_ceil(CHUNK).max(1)
    }

    /// Bodies whose mask width fits [`TENSOR_COLUMNS`] carry the tensor-unit
    /// path of many-row calls ([`tensor_attention`]).
    fn tensor(&self) -> bool {
        self.max_columns <= TENSOR_COLUMNS
    }

    fn line_workspace_bytes(&self) -> u64 {
        self.chunks() * CHUNK * 32
    }

    /// Linear-memory bytes: one score row of 32 bytes per mask column, then
    /// the tensor-unit path's matrices.
    pub fn workspace_bytes(&self) -> Result<u64, String> {
        Ok(match self.tensor_map(0)? {
            Some(map) => map.bytes,
            None => self.line_workspace_bytes(),
        })
    }

    /// The tensor-unit path's matrices after the score rows, from guest `base`.
    fn tensor_map(&self, base: u64) -> Result<Option<TensorMap>, String> {
        if !self.tensor() {
            return Ok(None);
        }
        let (m, q) = (self.max_columns, self.max_columns);
        let mut at = base + self.line_workspace_bytes();
        let mut take = |bytes: u64| {
            let start = at;
            at = (at + bytes).next_multiple_of(256);
            start
        };
        let keys = take(2 * m * MAX_WIDTH);
        let values = take(2 * MAX_WIDTH * m);
        let queries = take(2 * q * LANES * MAX_WIDTH);
        let scores = take(4 * m * q * LANES);
        let probabilities = take(2 * q * LANES * m);
        let outputs = take(4 * q * MAX_HEADS * MAX_WIDTH);
        let matrix = take(native_matmul::workspace_bytes_planned(
            &self.tensor_widths(),
            MatrixOutput::F32,
            MatmulPlan::default(),
        )?);
        Ok(Some(TensorMap {
            keys,
            values,
            queries,
            scores,
            probabilities,
            outputs,
            matrix,
            bytes: at - base,
        }))
    }

    /// The matrix body the tensor-unit path embeds for a body at guest
    /// `workspace`: `Y = X · Wᵀ` in FP32 over register-file slots 0..5.
    pub(crate) fn tensor_matrix(
        &self,
        workspace: u64,
    ) -> Result<Option<NativeDeviceTask>, String> {
        let Some(map) = self.tensor_map(workspace)? else {
            return Ok(None);
        };
        native_matmul::emit_callable_planned(
            MatmulArguments {
                input: 0,
                weights: 1,
                output: 2,
                rows: 3,
                outputs: 4,
                columns: 5,
                input_stride: None,
                weight_stride: None,
            },
            &self.tensor_widths(),
            map.matrix,
            &[],
            MatrixOutput::F32,
            MatmulPlan::default(),
        )
        .map(Some)
    }

    /// Contraction widths of the tensor-unit path: the head width (scores)
    /// and the mask width (values).
    fn tensor_widths(&self) -> Vec<u64> {
        let mut widths = vec![MAX_WIDTH, self.max_columns];
        widths.sort_unstable();
        widths.dedup();
        widths
    }

    fn arena(&self) -> Arena {
        let mut at = 0;
        let mut take = |bytes: u64| {
            let start = at;
            at = (at + bytes).next_multiple_of(256);
            start
        };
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
        let line_query = take(LINE_BYTES + 64);
        let line_output = take(LINE_BYTES);
        let all_sinks = take(2 * MAX_HEADS + 64);
        let indices = take(4 * CHUNK);
        let (valid, union) = if self.tensor() {
            (take(TENSOR_COLUMNS + 64), take(UNION_BYTES))
        } else {
            (0, 0)
        };
        Arena {
            mask,
            gather,
            slots,
            pointers,
            stage,
            scores,
            transposed,
            accumulators,
            output,
            counts,
            query,
            sinks,
            descriptor,
            line_query,
            line_output,
            all_sinks,
            indices,
            valid,
            union,
            bytes: at,
        }
    }

    fn frame(&self) -> u32 {
        (LOCALS + 256 + self.arena().bytes as u32).next_multiple_of(16)
    }

    /// Native stack of the body and its embedded copy and matrix routines.
    pub fn stack_bytes(&self) -> usize {
        let callee = if self.tensor() {
            native_matmul::STACK_BYTES
        } else {
            0
        };
        self.frame() as usize
            + crate::compiler::native_copy::STACK_BYTES.max(callee)
            + 64
    }
}

/// Guest offsets of the tensor-unit path's matrices.
#[derive(Copy, Clone, Debug)]
struct TensorMap {
    /// K rows of one KV head in mask-column order [M, D] (zero rows for
    /// unavailable slots).
    keys: u64,
    /// V of one KV head transposed [D, M].
    values: u64,
    /// The KV head's query rows (token, head) [q·group, D].
    queries: u64,
    /// FP32 products Kᵀ-ordered: [M, q·group].
    scores: u64,
    /// BF16 probabilities [q·group, M].
    probabilities: u64,
    /// FP32 value sums of every KV head: [KVh][q·group, D].
    outputs: u64,
    matrix: u64,
    bytes: u64,
}

#[derive(Copy, Clone, Debug)]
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
    /// One-chunk lines: the line's query row (all heads), its output row,
    /// and every head's sink.
    line_query: u64,
    line_output: u64,
    all_sinks: u64,
    /// i32 entries `slot·KVh` of the rows a source-indirect gather moves.
    indices: u64,
    /// Tensor-unit path: per mask column, 1 for an available slot.
    valid: u64,
    /// Tensor-unit path: the phase buffers ([`UNION_BYTES`]).
    union: u64,
    bytes: u64,
}

fn arena(a: &mut RngdAssembler, dst: u8, offset: u64) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, L_ARENA)?;
    if offset == 0 {
        return Ok(());
    }
    if offset < 4096 {
        return a.add_imm64(dst, dst, offset as u16);
    }
    a.mov_imm64(10, offset)?;
    a.add_reg64(dst, dst, 10)
}

/// `fmla vD.4s, vN.4s, vM.s[lane]`.
pub(crate) fn fmla_lane(a: &mut RngdAssembler, d: u8, n: u8, m: u8, lane: u8) {
    let (m, lane) = (u32::from(m), u32::from(lane));
    a.emit_word(
        0x4f80_1000
            | ((lane & 1) << 21)
            | (((m >> 4) & 1) << 20)
            | ((m & 15) << 16)
            | (((lane >> 1) & 1) << 11)
            | (u32::from(n) << 5)
            | u32::from(d),
    );
}

/// Copy X{bytes} bytes from X{src} to the arena at `offset` from their
/// 32-byte aligned cover; X0 = the arena address of the byte X{src} held.
/// Uses X1..X8 and the copy routine's X9..X12.
fn stage_span(
    a: &mut RngdAssembler,
    entry: Label,
    offset: u64,
    src: u8,
    bytes: u8,
) -> Result<(), String> {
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
fn gather_rows(
    a: &mut RngdAssembler,
    map: &Arena,
    offset: u64,
    src: u8,
    rows: u8,
    stride: u8,
    fragment: u8,
    stalled: Label,
) -> Result<(), String> {
    arena(a, 22, map.descriptor)?;
    for at in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 22, at)?;
    }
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
    a.clean_range(22, 256)?;
    // Destination lines leave the data cache before and after the transfer.
    arena(a, 1, offset)?;
    a.mul_reg64(2, rows, fragment)?;
    maintain(a, 1, 2, 0xd50b_7e20)?; // dc civac
    let blank = TucOperand::Immediate(EMPTY_SLOT);
    let commands = [
        (
            TucCommand::dma_w([0, 1, 2, 3])?,
            [TucOperand::Register(22), blank, blank, blank],
        ),
        (TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4]),
    ];
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &commands,
        11,
        [12, 13, 14, 15],
        Some(stalled),
    )?;
    arena(a, 1, offset)?;
    a.mul_reg64(2, rows, fragment)?;
    maintain(a, 1, 2, 0xd508_7620) // dc ivac
}

/// Cache maintenance `op` (DC with Xt in bits 0..4) over [X{address},
/// +X{bytes}) in 64-byte lines. Uses X3, X4.
fn maintain(
    a: &mut RngdAssembler,
    address: u8,
    bytes: u8,
    op: u32,
) -> Result<(), String> {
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

/// The embedded copy and source-indirect row routines.
#[derive(Copy, Clone)]
struct Routines {
    copy: Label,
    indexed: Label,
}

/// X14 rows of X0 bytes from table X16 at the i32 entries X17 (row k at
/// `X16 + entry_k·X0`) to X15 packed: source-indirect transfers of up to 32
/// rows ([`crate::compiler::native_copy::emit_indexed_rows`]), and the copy
/// routine row by row for a group the transfer leaves. Uses X1..X5, X9..X13.
fn indexed_gather(
    a: &mut RngdAssembler,
    routines: Routines,
) -> Result<(), String> {
    let (next, done, singles, advanced) =
        (a.label(), a.label(), a.label(), a.label());
    a.mov_imm64(4, 0)?;
    a.bind(next)?;
    a.cmp_reg64(4, 14)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(2, 14, 4)?;
    a.mov_imm64(3, 32)?;
    a.cmp_reg64(2, 3)?;
    a.csel64(2, 2, 3, Condition::Cc)?; // X2 = rows of the group
    a.mul_reg64(9, 4, 0)?;
    a.add_reg64(9, 15, 9)?;
    a.mov_reg64(10, 16)?;
    a.mov_reg64(11, 2)?;
    a.mov_reg64(12, 0)?;
    a.lsl_imm64(13, 4, 2)?;
    a.add_reg64(13, 17, 13)?;
    a.bl(routines.indexed)?;
    a.cmp_imm64(11, 0)?;
    a.b_cond(Condition::Eq, advanced)?;
    a.mov_imm64(3, 0)?;
    a.bind(singles)?;
    a.cmp_reg64(3, 2)?;
    a.b_cond(Condition::Cs, advanced)?;
    a.add_reg64(5, 4, 3)?;
    a.lsl_imm64(1, 5, 2)?;
    a.add_reg64(1, 17, 1)?;
    a.load(Width::Word, 1, 1, 0)?;
    a.mul_reg64(9, 5, 0)?;
    a.add_reg64(9, 15, 9)?;
    a.mul_reg64(10, 1, 0)?;
    a.add_reg64(10, 16, 10)?;
    a.mov_reg64(11, 0)?;
    native_core::call_copy(a, routines.copy)?;
    a.add_imm64(3, 3, 1)?;
    a.b(singles)?;
    a.bind(advanced)?;
    a.add_reg64(4, 4, 2)?;
    a.b(next)?;
    a.bind(done)
}

/// Select chunk X23 of line L_LINE from cache word `cache`: stage its mask
/// and gather spans, scan the selected slots, and point at their rows.
fn select_chunk(
    a: &mut RngdAssembler,
    routines: Routines,
    map: &Arena,
    cache: u32,
    stalled: Label,
) -> Result<(), String> {
    stage_chunk(a, routines.copy, map)?;
    scan_chunk(a, map)?;
    point_chunk(a, map, cache, routines, stalled)
}

/// Stage the mask and gather spans of chunk X23 of line L_LINE: X25 = the
/// chunk width, X27 = the mask bytes, X26 = the gather entries, X28 = their
/// count. Uses X0..X8 and the copy routine's X9..X12.
fn stage_chunk(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
) -> Result<(), String> {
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
    a.bind(gathered)
}

/// Scan the staged chunk (X27 mask, X26 gather, X28 count): the selected
/// nonnegative slots in column order into the slot list, their count in
/// L_NSEL, the low and high slot in L_LOW and L_HIGH. Uses X1..X7, X24.
fn scan_chunk(a: &mut RngdAssembler, map: &Arena) -> Result<(), String> {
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
    a.store(Width::Dword, 6, 31, L_LOW)?;
    a.store(Width::Dword, 7, 31, L_HIGH)
}

/// Pointers to the rows of the L_NSEL scanned slots in cache word `cache`
/// (slice L_SLICE): a span of at most CHUNK rows moves into the stage in one
/// DMA; a wider spread moves the selected rows into the stage through
/// [`indexed_gather`]. Uses X0..X8, X14..X17, X22, X24..X28.
fn point_chunk(
    a: &mut RngdAssembler,
    map: &Arena,
    cache: u32,
    routines: Routines,
    stalled: Label,
) -> Result<(), String> {
    let (pointers, direct, done) = (a.label(), a.label(), a.label());
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Dword, 6, 31, L_LOW)?;
    a.load(Width::Dword, 7, 31, L_HIGH)?;
    a.sub_reg64(5, 7, 6)?;
    a.cmp_imm64(5, CHUNK as u16)?;
    a.b_cond(Condition::Cs, direct)?;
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
    // A wider spread: the selected rows into the stage by source-indirect
    // transfers (row unit 2D, entry slot·KVh, table at the slice), pointer =
    // stage + k·2D.
    a.bind(direct)?;
    arena(a, 3, map.slots)?;
    arena(a, 4, map.indices)?;
    a.load(Width::Dword, 5, 31, L_KVH)?;
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    let listed = a.label();
    a.bind(listed)?;
    a.load(Width::Dword, 1, 3, 0)?;
    a.mul_reg64(1, 1, 5)?;
    a.store(Width::Word, 1, 4, 0)?;
    a.add_imm64(3, 3, 8)?;
    a.add_imm64(4, 4, 4)?;
    a.sub_imm64(24, 24, 1)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Ne, listed)?;
    arena(a, 15, map.stage)?;
    a.load(Width::Dword, 16, 31, cache)?;
    a.load(Width::Dword, 1, 31, L_SLICE)?;
    a.add_reg64(16, 16, 1)?;
    arena(a, 17, map.indices)?;
    a.load(Width::Dword, 14, 31, L_NSEL)?;
    a.load(Width::Dword, 0, 31, L_D)?;
    a.lsl_imm64(0, 0, 1)?;
    indexed_gather(a, routines)?;
    arena(a, 4, map.pointers)?;
    arena(a, 5, map.stage)?;
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    let staged = a.label();
    a.bind(staged)?;
    a.store(Width::Dword, 5, 4, 0)?;
    a.add_reg64(5, 5, 0)?;
    a.add_imm64(4, 4, 8)?;
    a.sub_imm64(24, 24, 1)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Ne, staged)?;
    a.bind(done)
}

/// Score chunk X23 between the arena and the workspace (`out` true writes).
fn score_chunk(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
    out: bool,
) -> Result<(), String> {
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
    if out {
        copy(a, entry, 2, 1, 3)?;
    } else {
        copy(a, entry, 1, 2, 3)?;
    }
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
pub fn emit_attention(
    plan: &AttentionPlan,
    workspace: u64,
) -> Result<NativeDeviceTask, String> {
    let map = plan.arena();
    let frame = plan.frame();
    let mut a = RngdAssembler::new();
    let (copy_entry, indexed_entry) = (a.label(), a.label());
    let routines = Routines {
        copy: copy_entry,
        indexed: indexed_entry,
    };
    let (outside, finished, stalled, returned) =
        (a.label(), a.label(), a.label(), a.label());
    a.reserve_stack(frame)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for pair in 0..4_u32 {
        let (t1, t2) = (8 + 2 * pair, 9 + 2 * pair);
        a.emit_word(
            0xad00_0000
                | (((QSAVE + 32 * pair) / 16) << 15)
                | (t2 << 10)
                | (31 << 5)
                | t1,
        );
    }
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, L_ARENA)?;
    a.mov_imm64(1, workspace)?;
    a.add_reg64(1, 1, 20)?;
    a.store(Width::Dword, 1, 31, L_WORKSPACE)?;
    a.load(Width::Dword, 2, 19, 0)?;
    a.add_reg64(2, 2, 20)?; // words
    for (index, local) in [
        (0_u32, L_QUERY),
        (1, L_GATHER),
        (2, L_KEYS),
        (3, L_VALUES),
        (4, L_MASK),
        (5, L_SINKS),
        (6, L_OUTPUT),
    ] {
        a.load(Width::Dword, 1, 2, 8 * index)?;
        a.add_reg64(1, 1, 20)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (index, local) in [
        (8_u32, L_B),
        (9, L_QN),
        (10, L_G),
        (11, L_M),
        (12, L_QH),
        (13, L_KVH),
        (14, L_D),
        (16, L_W),
    ] {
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
    // Many-row calls within the tensor bound take the tensor-unit path.
    let tensor = plan.tensor_map(workspace)?;
    let matrix_entry = a.label();
    if let Some(tmap) = tensor {
        let lines = a.label();
        tensor_attention(
            &mut a,
            plan,
            &map,
            &tmap,
            Entries {
                copy: copy_entry,
                indexed: indexed_entry,
                matrix: matrix_entry,
            },
            Exits {
                lines,
                finished,
                stalled,
                returned,
            },
        )?;
        a.bind(lines)?;
    }
    // One-chunk lines stage the query row, the mask and the gather list once
    // a line and every head's sink once a call (L_FAST).
    phase_start(&mut a, plan)?;
    a.store(Width::Dword, 31, 31, L_FAST)?;
    let general = a.label();
    a.load(Width::Dword, 1, 31, L_SINGLE)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, general)?;
    a.load(Width::Dword, 1, 31, L_QUERY_BYTES)?;
    a.mov_imm64(2, LINE_BYTES)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, general)?;
    a.load(Width::Dword, 26, 31, L_SINKS)?;
    a.load(Width::Dword, 27, 31, L_QH)?;
    a.lsl_imm64(27, 27, 1)?;
    stage_span(&mut a, copy_entry, map.all_sinks, 26, 27)?;
    a.store(Width::Dword, 0, 31, L_SPTR)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, L_FAST)?;
    a.bind(general)?;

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
    let staged = a.label();
    a.load(Width::Dword, 1, 31, L_FAST)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, staged)?;
    a.load(Width::Dword, 1, 31, L_LINE)?;
    a.load(Width::Dword, 27, 31, L_QUERY_BYTES)?;
    a.mul_reg64(1, 1, 27)?;
    a.load(Width::Dword, 2, 31, L_QUERY)?;
    a.add_reg64(26, 1, 2)?;
    stage_span(&mut a, copy_entry, map.line_query, 26, 27)?;
    a.store(Width::Dword, 0, 31, L_QPTR)?;
    a.mov_imm64(23, 0)?;
    stage_chunk(&mut a, copy_entry, &map)?;
    for (register, local) in
        [(27_u8, L_MPTR), (26, L_GPTR), (28, L_GCOUNT), (25, L_CW)]
    {
        a.store(Width::Dword, register, 31, local)?;
    }
    a.bind(staged)?;
    phase_mark(&mut a, plan, 0)?;
    a.store(Width::Dword, 31, 31, L_KV)?;
    let next_kv = a.label();
    let line_done = a.label();
    a.bind(next_kv)?;
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.load(Width::Dword, 2, 31, L_KVH)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, line_done)?;
    kv_group(&mut a, plan, routines, &map, stalled)?;
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_KV)?;
    a.b(next_kv)?;
    a.bind(line_done)?;
    // One-chunk lines: the line's output row (every head) in one copy.
    let written = a.label();
    a.load(Width::Dword, 1, 31, L_FAST)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, written)?;
    a.load(Width::Dword, 1, 31, L_LINE)?;
    a.load(Width::Dword, 3, 31, L_QUERY_BYTES)?;
    a.mul_reg64(1, 1, 3)?;
    a.load(Width::Dword, 2, 31, L_OUTPUT)?;
    a.add_reg64(1, 1, 2)?;
    arena(&mut a, 2, map.line_output)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    a.bind(written)?;
    phase_mark(&mut a, plan, 5)?;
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
        a.emit_word(
            0xad40_0000
                | (((QSAVE + 32 * pair) / 16) << 15)
                | (t2 << 10)
                | (31 << 5)
                | t1,
        );
    }
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(frame)?;
    a.ret(30)?;
    native_core::append_copy(&mut a, copy_entry)?;
    native_core::append_indexed_rows(&mut a, indexed_entry)?;
    if let Some(matrix) = plan.tensor_matrix(workspace)? {
        crate::compiler::native_mxfp4::append_callable(
            &mut a,
            matrix_entry,
            &matrix,
        )?;
    }
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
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
fn prepare_group(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
) -> Result<(), String> {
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
    let (query_staged, query_general) = (a.label(), a.label());
    a.load(Width::Dword, 5, 31, L_FAST)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, query_general)?;
    // The line's staged row: offset kv·group·D·2.
    a.load(Width::Dword, 26, 31, L_QPTR)?;
    a.add_reg64(26, 26, 2)?;
    a.b(query_staged)?;
    a.bind(query_general)?;
    a.load(Width::Dword, 2, 31, L_QUERY)?;
    a.add_reg64(26, 1, 2)?;
    a.mul_reg64(27, 3, 4)?;
    a.lsl_imm64(27, 27, 1)?;
    stage_span(a, entry, map.query, 26, 27)?;
    a.mov_reg64(26, 0)?;
    a.bind(query_staged)?;
    // Transposed lanes: T[l][j] = q[j·D + l] for j < group, 0 beyond. Eight
    // heads over whole eight-column steps transpose 4×4 FP32 blocks by TRN.
    arena(a, 1, map.transposed)?;
    let (scalar, transposed) = (a.label(), a.label());
    a.load(Width::Dword, 3, 31, L_GROUP)?;
    a.cmp_imm64(3, LANES as u16)?;
    a.b_cond(Condition::Ne, scalar)?;
    a.load(Width::Dword, 4, 31, L_D)?;
    a.mov_imm64(5, 7)?;
    a.and_reg64(5, 4, 5)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, scalar)?;
    // X5 = column l0, X6 = head row bytes D·2, X7 = &T[l0].
    a.mov_imm64(5, 0)?;
    a.lsl_imm64(6, 4, 1)?;
    a.mov_reg64(7, 1)?;
    let step = a.label();
    a.bind(step)?;
    a.cmp_reg64(5, 4)?;
    a.b_cond(Condition::Cs, transposed)?;
    // Head j's columns l0..l0+8 widen into v(2j) (l0..) and v(2j+1) (l0+4..).
    a.lsl_imm64(2, 5, 1)?;
    a.add_reg64(2, 26, 2)?;
    for j in 0..LANES as u8 {
        ldr_q(a, 16, 2);
        widen(a, 2 * j, 2 * j + 1, 16);
        a.add_reg64(2, 2, 6)?;
    }
    for (half, column) in [(0_u8, 0_u32), (1, 4)] {
        for heads in [0_u8, 4] {
            let r = |h: u8| 2 * (heads + h) + half;
            a.emit_word(three(0x4e80_2800, 17, r(0), r(1))); // trn1 .4s
            a.emit_word(three(0x4e80_6800, 18, r(0), r(1))); // trn2 .4s
            a.emit_word(three(0x4e80_2800, 19, r(2), r(3)));
            a.emit_word(three(0x4e80_6800, 20, r(2), r(3)));
            a.emit_word(three(0x4ec0_2800, 21, 17, 19)); // column c
            a.emit_word(three(0x4ec0_2800, 22, 18, 20)); // c + 1
            a.emit_word(three(0x4ec0_6800, 23, 17, 19)); // c + 2
            a.emit_word(three(0x4ec0_6800, 24, 18, 20)); // c + 3
            for (i, value) in [21_u8, 22, 23, 24].into_iter().enumerate() {
                let offset = 32 * (column + i as u32) + 4 * u32::from(heads);
                a.emit_word(
                    0x3d80_0000
                        | ((offset / 16) << 10)
                        | (7 << 5)
                        | u32::from(value),
                ); // str q, [x7, #offset]
            }
        }
    }
    a.add_imm64(5, 5, 8)?;
    a.add_imm64(7, 7, 256)?;
    a.b(step)?;
    a.bind(scalar)?;
    for offset in (0..(32 * MAX_WIDTH) as u32).step_by(8) {
        a.store(Width::Dword, 31, 1, offset)?;
    }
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
    a.bind(transposed)?;
    // Sinks: lanes j < group from sinks[kv·group + j].
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.load(Width::Dword, 2, 31, L_GROUP)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 1)?;
    let (sinks_staged, sinks_general) = (a.label(), a.label());
    a.load(Width::Dword, 5, 31, L_FAST)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, sinks_general)?;
    a.load(Width::Dword, 0, 31, L_SPTR)?;
    a.add_reg64(0, 0, 1)?;
    a.b(sinks_staged)?;
    a.bind(sinks_general)?;
    a.load(Width::Dword, 3, 31, L_SINKS)?;
    a.add_reg64(26, 1, 3)?;
    a.lsl_imm64(27, 2, 1)?;
    stage_span(a, entry, map.sinks, 26, 27)?;
    a.bind(sinks_staged)?;
    arena(a, 1, map.output)?; // eight FP32 sink lanes, zero beyond the group
    for offset in (0..32).step_by(8) {
        a.store(Width::Dword, 31, 1, offset)?;
    }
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
    for offset in (0..(4 * LANES * MAX_WIDTH) as u32).step_by(8) {
        a.store(Width::Dword, 31, 1, offset)?;
    }
    Ok(())
}

/// Scores of the selected slots of one chunk: lanes `bf16(Σ_l q·k · scale)`
/// in the score rows, and the peak. Four slots a step keep eight FMLA
/// chains in flight (slot i in [`QUAD_ACC`]`[i]`, its eight widened keys in
/// [`QUAD_KEYS`]`[i]`) and share each transposed query load; each chain
/// still adds its slot's products in l order, and the slots leave their
/// scores and peak updates in slot order. The remaining slots take one
/// slot a step.
fn chunk_scores(a: &mut RngdAssembler, map: &Arena) -> Result<(), String> {
    let (quad, single, next, done) =
        (a.label(), a.label(), a.label(), a.label());
    arena(a, 26, map.pointers)?;
    arena(a, 27, map.scores)?;
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    a.load(Width::Dword, 28, 31, L_D)?;
    a.lsr_imm64(28, 28, 3)?; // eight lanes a step
    a.bind(quad)?;
    a.cmp_imm64(24, 4)?;
    a.b_cond(Condition::Cc, single)?;
    for (slot, register) in QUAD_POINTERS.into_iter().enumerate() {
        a.load(Width::Dword, register, 26, 8 * slot as u32)?;
    }
    arena(a, 2, map.transposed)?;
    for [lo, hi] in QUAD_ACC {
        a.emit_word(0x6f00_e400 | u32::from(lo)); // movi vLo.2d, #0
        a.emit_word(0x6f00_e400 | u32::from(hi));
    }
    a.mov_reg64(3, 28)?;
    let quad_step = a.label();
    a.bind(quad_step)?;
    for (slot, register) in QUAD_POINTERS.into_iter().enumerate() {
        ldr_q_post(a, QUAD_LOADS[slot], register, 16);
    }
    for slot in 0..4 {
        widen(a, QUAD_KEYS[slot][0], QUAD_KEYS[slot][1], QUAD_LOADS[slot]);
    }
    for e in 0..8_u8 {
        ldp_q_post(a, 2, 3, 2);
        for slot in 0..4 {
            let (k, lane) = (QUAD_KEYS[slot][usize::from(e / 4)], e % 4);
            fmla_lane(a, QUAD_ACC[slot][0], 2, k, lane);
            fmla_lane(a, QUAD_ACC[slot][1], 3, k, lane);
        }
    }
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, quad_step)?;
    for [lo, hi] in QUAD_ACC {
        score_out(a, lo, hi);
    }
    a.add_imm64(26, 26, 32)?;
    a.sub_imm64(24, 24, 4)?;
    a.b(quad)?;
    a.bind(single)?;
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
    // A BF16 product is exact in FP32: FMLA keeps the separate product and
    // sum's value.
    for e in 0..8_u8 {
        let (k, lane) = (if e < 4 { 4 } else { 5 }, e % 4);
        ldp_q_post(a, 2, 3, 2);
        fmla_lane(a, 0, 2, k, lane);
        fmla_lane(a, 1, 3, k, lane);
    }
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, step)?;
    score_out(a, 0, 1);
    a.add_imm64(26, 26, 8)?;
    a.sub_imm64(24, 24, 1)?;
    a.b(next)?;
    a.bind(done)
}

/// One slot's eight scores in vLo, vHi: `bf16(s · scale)` to the score row
/// at X27 (advanced 32 B), then the strict `>` peak. Uses v6.
fn score_out(a: &mut RngdAssembler, lo: u8, hi: u8) {
    a.emit_word(three(0x6e20_dc00, lo, lo, SCALE));
    a.emit_word(three(0x6e20_dc00, hi, hi, SCALE));
    round_bf16(a, lo, 6);
    round_bf16(a, hi, 6);
    a.emit_word(0xac81_0360 | (u32::from(hi) << 10) | u32::from(lo)); // stp qLo, qHi, [x27], #32
    // peak = score > peak ? score : peak.
    for (score, peak) in [(lo, PEAK[0]), (hi, PEAK[1])] {
        a.emit_word(three(0x6ea0_e400, 6, score, peak)); // fcmgt v6 = score > peak
        a.emit_word(three(0x6ea0_1c00, peak, score, 6)); // bit peak, score, v6
    }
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
    // Eight value lanes l..l+8 at a time over every selected row: the eight
    // heads' sums stay in registers (head j in ACC[2j], ACC[2j+1]; v8..v15
    // keep the peak, denominator, scale and sinks of later chunks) and each
    // row adds `p_j · v[l..]` by FMLA (a BF16 probability times a BF16 value
    // is exact in FP32). Lanes past the group are never written out.
    a.store(Width::Dword, 31, 31, L_QUARTER)?;
    let (slice, slices_done) = (a.label(), a.label());
    a.bind(slice)?;
    a.load(Width::Dword, 1, 31, L_QUARTER)?;
    a.lsl_imm64(1, 1, 3)?;
    a.load(Width::Dword, 2, 31, L_D)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, slices_done)?;
    // X25 = &acc[0][8·slice]; heads 256 B apart.
    arena(a, 25, map.accumulators)?;
    a.lsl_imm64(3, 1, 2)?;
    a.add_reg64(25, 25, 3)?;
    a.lsl_imm64(28, 1, 1)?; // value byte offset
    for j in 0..LANES as usize {
        let (lo, hi) = (u32::from(ACC[2 * j]), u32::from(ACC[2 * j + 1]));
        a.add_imm64(3, 25, (256 * j) as u16)?;
        a.emit_word(0xad40_0000 | (hi << 10) | (3 << 5) | lo); // ldp
    }
    arena(a, 26, map.pointers)?;
    arena(a, 27, map.scores)?;
    a.load(Width::Dword, 24, 31, L_NSEL)?;
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, rows_done)?;
    a.load(Width::Dword, 5, 26, 0)?;
    a.add_reg64(5, 5, 28)?;
    ldr_q(a, 16, 5);
    widen(a, 26, 27, 16);
    ldp_q_post(a, 24, 25, 27);
    for j in 0..LANES as usize {
        let (p, lane) = (if j < 4 { 24 } else { 25 }, (j % 4) as u8);
        fmla_lane(a, ACC[2 * j], 26, p, lane);
        fmla_lane(a, ACC[2 * j + 1], 27, p, lane);
    }
    a.add_imm64(26, 26, 8)?;
    a.sub_imm64(24, 24, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    for j in 0..LANES as usize {
        let (lo, hi) = (u32::from(ACC[2 * j]), u32::from(ACC[2 * j + 1]));
        a.add_imm64(3, 25, (256 * j) as u16)?;
        a.emit_word(0xad00_0000 | (hi << 10) | (3 << 5) | lo); // stp
    }
    a.load(Width::Dword, 1, 31, L_QUARTER)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_QUARTER)?;
    a.b(slice)?;
    a.bind(slices_done)
}

/// The three passes of KV head L_KV of line L_LINE and its output rows.
fn kv_group(
    a: &mut RngdAssembler,
    plan: &AttentionPlan,
    routines: Routines,
    map: &Arena,
    stalled: Label,
) -> Result<(), String> {
    let entry = routines.copy;
    prepare_group(a, entry, map)?;
    vector_constants(a)?;
    a.load(Width::Dword, 1, 31, L_SCALE)?;
    splat_register(a, SCALE, 1);
    a.emit_word(
        0x4ea0_1c00
            | (u32::from(SINK[0]) << 16)
            | (u32::from(SINK[0]) << 5)
            | u32::from(PEAK[0]),
    );
    a.emit_word(
        0x4ea0_1c00
            | (u32::from(SINK[1]) << 16)
            | (u32::from(SINK[1]) << 5)
            | u32::from(PEAK[1]),
    );
    // Slice offset kv·D·2 within a slot row.
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.load(Width::Dword, 2, 31, L_D)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_SLICE)?;
    // Pass 1: scores and the peak.
    let chunks = |a: &mut RngdAssembler,
                  body: &dyn Fn(&mut RngdAssembler) -> Result<(), String>|
     -> Result<(), String> {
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
        // One-chunk lines scan the line's staged mask and gather list.
        let (selected, general) = (a.label(), a.label());
        a.load(Width::Dword, 1, 31, L_FAST)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Eq, general)?;
        for (register, local) in
            [(27_u8, L_MPTR), (26, L_GPTR), (28, L_GCOUNT), (25, L_CW)]
        {
            a.load(Width::Dword, register, 31, local)?;
        }
        scan_chunk(a, map)?;
        point_chunk(a, map, L_KEYS, routines, stalled)?;
        a.b(selected)?;
        a.bind(general)?;
        select_chunk(a, routines, map, L_KEYS, stalled)?;
        a.bind(selected)?;
        phase_mark(a, plan, 1)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        arena(a, 1, map.counts)?;
        a.lsl_imm64(2, 23, 3)?;
        a.add_reg64(1, 1, 2)?;
        a.load(Width::Dword, 2, 31, L_NSEL)?;
        a.store(Width::Dword, 2, 1, 0)?;
        vector_constants(a)?;
        chunk_scores(a, map)?;
        phase_mark(a, plan, 2)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        score_chunk(a, entry, map, true)
    })?;
    // den = exp(sink − peak).
    vector_constants(a)?;
    a.emit_word(three(0x4ea0_d400, DEN[0], SINK[0], PEAK[0]));
    a.emit_word(three(0x4ea0_d400, DEN[1], SINK[1], PEAK[1]));
    a.emit_word(
        0x4ea0_1c00 | (u32::from(DEN[0]) << 16) | (u32::from(DEN[0]) << 5) | 2,
    );
    a.emit_word(
        0x4ea0_1c00 | (u32::from(DEN[1]) << 16) | (u32::from(DEN[1]) << 5) | 3,
    );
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
        score_chunk(a, entry, map, true)?;
        phase_mark(a, plan, 3)
    })?;
    // Pass 3: probabilities and the value sums.
    chunks(a, &|a| {
        load_count(a, map)?;
        score_chunk(a, entry, map, false)?;
        a.load(Width::Dword, 23, 31, L_K)?;
        // One-chunk lines keep pass 1's slot list: point at the values.
        let (selected, general) = (a.label(), a.label());
        a.load(Width::Dword, 1, 31, L_FAST)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Eq, general)?;
        point_chunk(a, map, L_VALUES, routines, stalled)?;
        a.b(selected)?;
        a.bind(general)?;
        select_chunk(a, routines, map, L_VALUES, stalled)?;
        a.bind(selected)?;
        phase_mark(a, plan, 1)?;
        vector_constants(a)?;
        chunk_values(a, map)?;
        phase_mark(a, plan, 4)
    })?;
    // Output rows: group heads × D values at line·Qh·D + kv·group·D. One-chunk
    // lines narrow them into the line's output row (offset kv·group·D·2).
    vector_constants(a)?;
    arena(a, 1, map.accumulators)?;
    let (target, general_target) = (a.label(), a.label());
    a.load(Width::Dword, 4, 31, L_FAST)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, general_target)?;
    a.load(Width::Dword, 4, 31, L_KV)?;
    a.load(Width::Dword, 5, 31, L_GROUP)?;
    a.mul_reg64(4, 4, 5)?;
    a.load(Width::Dword, 5, 31, L_D)?;
    a.mul_reg64(4, 4, 5)?;
    a.lsl_imm64(4, 4, 1)?;
    arena(a, 3, map.line_output)?;
    a.add_reg64(3, 3, 4)?;
    a.b(target)?;
    a.bind(general_target)?;
    arena(a, 3, map.output)?;
    a.bind(target)?;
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
    let written = a.label();
    a.load(Width::Dword, 1, 31, L_FAST)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, written)?;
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
    copy(a, entry, 1, 2, 3)?;
    a.bind(written)
}

// ---------------------------------------------------------------------------
// Tensor-unit path.

#[derive(Copy, Clone)]
struct Entries {
    copy: Label,
    indexed: Label,
    matrix: Label,
}

#[derive(Copy, Clone)]
struct Exits {
    lines: Label,
    finished: Label,
    stalled: Label,
    returned: Label,
}

/// `umov wD, vN.h[lane]`.
fn umov_h(a: &mut RngdAssembler, d: u8, n: u8, lane: u8) {
    let imm5 = (u32::from(lane) << 2) | 2;
    a.emit_word(
        0x0e00_3c00 | (imm5 << 16) | (u32::from(n) << 5) | u32::from(d),
    );
}

/// `st1 {vT.h}[lane], [xN], xM`: store lane `lane`, then X{n} += X{m}.
fn st1_h_post(a: &mut RngdAssembler, t: u8, lane: u8, n: u8, m: u8) {
    let lane = u32::from(lane);
    let (q, s, size) = ((lane >> 2) & 1, (lane >> 1) & 1, (lane & 1) << 1);
    a.emit_word(
        0x0d80_4000
            | (q << 30)
            | (u32::from(m) << 16)
            | (s << 12)
            | (size << 10)
            | (u32::from(n) << 5)
            | u32::from(t),
    );
}

/// One strided tensor DMA: X{count} fragments of `fragment` bytes from
/// X{src} at stride X{src_stride} to X{dst} at stride X{dst_stride}. An end
/// in the PE-local SCM window takes the cache maintenance of
/// [`gather_rows`]: a source is cleaned first; a destination is cleaned and
/// invalidated before the transfer and invalidated after it. Uses X1..X4,
/// X11..X16, X22.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn strided_dma(
    a: &mut RngdAssembler,
    map: &Arena,
    src: u8,
    dst: u8,
    count: u8,
    fragment: u64,
    src_stride: u8,
    dst_stride: u8,
    src_scm: bool,
    dst_scm: bool,
    stalled: Label,
) -> Result<(), String> {
    arena(a, 22, map.descriptor)?;
    for at in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 22, at)?;
    }
    a.store(Width::Dword, src, 22, 0x10)?;
    a.store(Width::Dword, dst, 22, 0x18)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Half, 1, 22, 0x20)?;
    a.store(Width::Half, 1, 22, 0x50)?;
    a.mov_imm64(1, fragment)?;
    a.store(Width::Word, 1, 22, 0x30)?;
    a.store(Width::Word, 1, 22, 0x60)?;
    a.store(Width::Half, count, 22, 0x22)?;
    a.store(Width::Half, count, 22, 0x52)?;
    a.store(Width::Word, src_stride, 22, 0x34)?;
    a.store(Width::Word, dst_stride, 22, 0x64)?;
    a.mov_imm64(1, 1)?;
    for axis in 2..8_u32 {
        a.store(Width::Half, 1, 22, 0x20 + 2 * axis)?;
        a.store(Width::Half, 1, 22, 0x50 + 2 * axis)?;
    }
    a.clean_range(22, 256)?;
    if src_scm {
        a.mul_reg64(2, count, src_stride)?;
        maintain(a, src, 2, 0xd50b_7a20)?; // dc cvac
    }
    if dst_scm {
        a.mul_reg64(2, count, dst_stride)?;
        maintain(a, dst, 2, 0xd50b_7e20)?; // dc civac
    }
    let blank = TucOperand::Immediate(EMPTY_SLOT);
    let commands = [
        (
            TucCommand::dma_w([0, 1, 2, 3])?,
            [TucOperand::Register(22), blank, blank, blank],
        ),
        (TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4]),
    ];
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(
        &commands,
        11,
        [12, 13, 14, 15],
        Some(stalled),
    )?;
    if dst_scm {
        a.mul_reg64(2, count, dst_stride)?;
        maintain(a, dst, 2, 0xd508_7620)?; // dc ivac
    }
    Ok(())
}

/// Matrix register-file entry of a tensor-path call.
#[derive(Copy, Clone)]
enum Arg {
    Reg(u8),
    Const(u64),
}

/// `Y = X · Wᵀ` in FP32 through the embedded matrix body; a nonzero status
/// returns it.
fn matrix_call(
    a: &mut RngdAssembler,
    entries: Entries,
    exits: Exits,
    args: [Arg; 6],
) -> Result<(), String> {
    for (slot, arg) in args.iter().enumerate() {
        let offset = L_T_RF + 8 * slot as u32;
        match *arg {
            Arg::Reg(register) => {
                a.store(Width::Dword, register, 31, offset)?
            }
            Arg::Const(value) => {
                a.mov_imm64(9, value)?;
                a.store(Width::Dword, 9, 31, offset)?;
            }
        }
    }
    a.add_imm64(19, 31, L_T_RF as u16)?;
    a.bl(entries.matrix)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Ne, exits.returned)
}

/// Start the phase clock of a phased body.
fn phase_start(
    a: &mut RngdAssembler,
    plan: &AttentionPlan,
) -> Result<(), String> {
    if plan.phases.is_none() {
        return Ok(());
    }
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.store(Width::Dword, 9, 31, L_T_PHASE)
}

/// Add the ticks since the last mark to phase `index` and restart the
/// clock. Uses X9..X12.
fn phase_mark(
    a: &mut RngdAssembler,
    plan: &AttentionPlan,
    index: u64,
) -> Result<(), String> {
    let Some(base) = plan.phases else {
        return Ok(());
    };
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.load(Width::Dword, 10, 31, L_T_PHASE)?;
    a.store(Width::Dword, 9, 31, L_T_PHASE)?;
    a.sub_reg64(9, 9, 10)?;
    a.mov_imm64(10, base + 16 * index)?;
    a.emit_word(0xa940_314b); // ldp x11, x12, [x10]
    a.emit_word(0x9100_056b); // add x11, x11, #1
    a.emit_word(0x8b09_018c); // add x12, x12, x9
    a.emit_word(0xa900_314b); // stp x11, x12, [x10]
    a.dc_civac(10)
}

/// Branch to `lines` unless local `local` equals `value`.
fn require(
    a: &mut RngdAssembler,
    local: u32,
    value: u64,
    lines: Label,
) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, local)?;
    a.mov_imm64(2, value)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Ne, lines)
}

/// The tensor-unit path of `attend` for one sequence of many query rows
/// whose mask spans the gather list (`M = G`, origin 0) at the compiled
/// width and eight query heads per KV head of width 64. Per KV head: the
/// available slots' rows move by source-indirect transfers
/// ([`indexed_gather`]), the K rows in mask-column order and Vᵀ (zero for
/// unavailable slots) and the heads' query rows go to the workspace; the matrix
/// body forms the FP32 products `S[c, (t, j)] = Σ_l k_c·q_(t,j)`; the core
/// takes each token's eight heads as FP32 lanes over the selected columns with
/// the source's rounding points (`bf16(dot · scale)`, the peak over the sink
/// and the selected scores with strict `>`, `exp(sink − peak) + Σ exp(s −
/// peak)` in column order, `bf16(w / den)`) and writes the BF16 probability
/// rows; the matrix body forms `P · V` in FP32, and the core rounds the sums
/// into the output rows. Other calls branch to `lines` before any output.
fn tensor_attention(
    a: &mut RngdAssembler,
    plan: &AttentionPlan,
    map: &Arena,
    tmap: &TensorMap,
    entries: Entries,
    exits: Exits,
) -> Result<(), String> {
    let m = plan.max_columns;
    let lines = exits.lines;
    phase_start(a, plan)?;
    require(a, L_B, 1, lines)?;
    require(a, L_GROUP, LANES, lines)?;
    require(a, L_D, MAX_WIDTH, lines)?;
    require(a, L_M, m, lines)?;
    require(a, L_G, m, lines)?;
    a.load(Width::Dword, 1, 31, L_QN)?;
    a.cmp_imm64(1, plan.min_tensor_rows.max(TOKEN_BATCH) as u16)?;
    a.b_cond(Condition::Cc, lines)?;
    a.mov_imm64(2, m)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, lines)?;
    a.mov_imm64(2, TOKEN_BATCH - 1)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, lines)?;
    a.load(Width::Dword, 1, 31, L_QUERY_BYTES)?;
    a.mov_imm64(2, LINE_BYTES)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, lines)?;

    // Gather entries: slots[c] = the column's row among the available ones
    // or −1, valid[c], and the available rows' entries slot·KVh.
    a.load(Width::Dword, 26, 31, L_GATHER)?;
    a.mov_imm64(27, 4 * m)?;
    stage_span(a, entries.copy, map.gather, 26, 27)?;
    a.mov_reg64(26, 0)?; // X26 = staged gather entries
    a.load(Width::Dword, 7, 31, L_KVH)?;
    a.mov_imm64(24, 0)?; // available count
    let (next, done, skip, stored) =
        (a.label(), a.label(), a.label(), a.label());
    a.mov_imm64(4, 0)?;
    arena(a, 3, map.slots)?;
    arena(a, 5, map.valid)?;
    arena(a, 6, map.indices)?;
    a.bind(next)?;
    a.cmp_imm64(4, m as u16)?;
    a.b_cond(Condition::Cs, done)?;
    a.lsl_imm64(1, 4, 2)?;
    a.add_reg64(1, 26, 1)?;
    a.load(Width::Word, 2, 1, 0)?;
    a.mov_imm64(1, 0x8000_0000)?;
    a.and_reg64(1, 2, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, skip)?;
    a.mul_reg64(2, 2, 7)?;
    a.store(Width::Word, 2, 6, 0)?;
    a.add_imm64(6, 6, 4)?;
    a.store(Width::Dword, 24, 3, 0)?;
    a.add_imm64(24, 24, 1)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Byte, 1, 5, 0)?;
    a.b(stored)?;
    a.bind(skip)?;
    a.mov_imm64(1, u64::MAX)?;
    a.store(Width::Dword, 1, 3, 0)?;
    a.store(Width::Byte, 31, 5, 0)?;
    a.bind(stored)?;
    a.add_imm64(3, 3, 8)?;
    a.add_imm64(5, 5, 1)?;
    a.add_imm64(4, 4, 1)?;
    a.b(next)?;
    a.bind(done)?;
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Eq, lines)?;
    a.store(Width::Dword, 24, 31, L_T_ROWS)?;
    // Every head's sink, and a zero row for unavailable slots.
    a.load(Width::Dword, 26, 31, L_SINKS)?;
    a.load(Width::Dword, 27, 31, L_QH)?;
    a.lsl_imm64(27, 27, 1)?;
    stage_span(a, entries.copy, map.all_sinks, 26, 27)?;
    a.store(Width::Dword, 0, 31, L_T_SINKS)?;
    arena(a, 1, map.transposed)?;
    for offset in (0..(2 * MAX_WIDTH) as u32).step_by(8) {
        a.store(Width::Dword, 31, 1, offset)?;
    }
    phase_mark(a, plan, 0)?;

    // KV heads.
    a.store(Width::Dword, 31, 31, L_KV)?;
    let (next_kv, kv_done) = (a.label(), a.label());
    a.bind(next_kv)?;
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.load(Width::Dword, 2, 31, L_KVH)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, kv_done)?;
    tensor_operands(a, plan, map, tmap, entries, exits)?;
    phase_mark(a, plan, 1)?;
    // S = K · Qᵀ: [M, q·group] FP32.
    a.load(Width::Dword, 3, 31, L_QN)?;
    a.lsl_imm64(3, 3, LANES.trailing_zeros() as u8)?;
    matrix_call(
        a,
        entries,
        exits,
        [
            Arg::Const(tmap.keys),
            Arg::Const(tmap.queries),
            Arg::Const(tmap.scores),
            Arg::Const(m),
            Arg::Reg(3),
            Arg::Const(MAX_WIDTH),
        ],
    )?;
    phase_mark(a, plan, 2)?;
    tensor_softmax(a, plan, map, tmap, entries, exits)?;
    phase_mark(a, plan, 3)?;
    // O_kv = P · V: [q·group, D] FP32 into the KV head's sums.
    a.load(Width::Dword, 1, 31, L_QN)?;
    a.lsl_imm64(1, 1, LANES.trailing_zeros() as u8)?;
    a.load(Width::Dword, 2, 31, L_KV)?;
    a.mul_reg64(2, 2, 1)?;
    a.mov_imm64(4, 4 * MAX_WIDTH)?;
    a.mul_reg64(2, 2, 4)?;
    a.mov_imm64(4, tmap.outputs)?;
    a.add_reg64(2, 2, 4)?;
    matrix_call(
        a,
        entries,
        exits,
        [
            Arg::Const(tmap.probabilities),
            Arg::Const(tmap.values),
            Arg::Reg(2),
            Arg::Reg(1),
            Arg::Const(MAX_WIDTH),
            Arg::Const(m),
        ],
    )?;
    phase_mark(a, plan, 4)?;
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_KV)?;
    a.b(next_kv)?;
    a.bind(kv_done)?;
    tensor_output(a, map, tmap, entries)?;
    phase_mark(a, plan, 5)?;
    a.b(exits.finished)
}

/// The workspace operands of KV head L_KV: K rows in mask-column order,
/// Vᵀ, and the group's query rows `(t, j)`.
fn tensor_operands(
    a: &mut RngdAssembler,
    plan: &AttentionPlan,
    map: &Arena,
    tmap: &TensorMap,
    entries: Entries,
    exits: Exits,
) -> Result<(), String> {
    let m = plan.max_columns;
    let row = 2 * MAX_WIDTH;
    // The available rows of the KV head's slice: K into the stage, V into
    // the union (row unit D·2, entry slot·KVh, table at the slice).
    for (cache, offset) in
        [(L_KEYS, map.stage), (L_VALUES, map.union + U_VSTAGE)]
    {
        arena(a, 15, offset)?;
        a.load(Width::Dword, 16, 31, cache)?;
        a.load(Width::Dword, 1, 31, L_KV)?;
        a.lsl_imm64(1, 1, row.trailing_zeros() as u8)?;
        a.add_reg64(16, 16, 1)?;
        arena(a, 17, map.indices)?;
        a.load(Width::Dword, 14, 31, L_T_ROWS)?;
        a.mov_imm64(0, row)?;
        indexed_gather(
            a,
            Routines {
                copy: entries.copy,
                indexed: entries.indexed,
            },
        )?;
    }
    // K rows in column order: build[c] = stage[slot] or the zero row.
    let (next, done, zero) = (a.label(), a.label(), a.label());
    arena(a, 3, map.slots)?;
    arena(a, 5, map.union + U_BUILD)?;
    arena(a, 6, map.stage)?;
    arena(a, 7, map.transposed)?;
    a.mov_imm64(4, m)?;
    a.bind(next)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Dword, 2, 3, 0)?;
    a.mov_reg64(1, 7)?;
    a.mov_imm64(8, 0x8000_0000_0000_0000)?;
    a.and_reg64(8, 2, 8)?;
    a.cmp_imm64(8, 0)?;
    a.b_cond(Condition::Ne, zero)?;
    a.lsl_imm64(1, 2, row.trailing_zeros() as u8)?;
    a.add_reg64(1, 1, 6)?;
    a.bind(zero)?;
    for _ in 0..(row / 32) {
        ldp_q_post(a, 0, 1, 1);
        a.emit_word(0xac81_04a0); // stp q0, q1, [x5], #32
    }
    a.add_imm64(3, 3, 8)?;
    a.sub_imm64(4, 4, 1)?;
    a.b(next)?;
    a.bind(done)?;
    guest(a, 1, tmap.keys)?;
    arena(a, 2, map.union + U_BUILD)?;
    a.mov_imm64(3, m * row)?;
    copy(a, entries.copy, 1, 2, 3)?;
    // Vᵀ: build[d][c] = vstage[slot][d] or 0.
    let (next, done, zero) = (a.label(), a.label(), a.label());
    arena(a, 3, map.slots)?;
    arena(a, 6, map.union + U_VSTAGE)?;
    arena(a, 7, map.transposed)?;
    a.mov_imm64(8, 2 * m)?; // Vᵀ row stride
    a.mov_imm64(4, 0)?;
    a.bind(next)?;
    a.cmp_imm64(4, m as u16)?;
    a.b_cond(Condition::Cs, done)?;
    a.load(Width::Dword, 2, 3, 0)?;
    a.mov_reg64(1, 7)?;
    a.mov_imm64(5, 0x8000_0000_0000_0000)?;
    a.and_reg64(5, 2, 5)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, zero)?;
    a.lsl_imm64(1, 2, row.trailing_zeros() as u8)?;
    a.add_reg64(1, 1, 6)?;
    a.bind(zero)?;
    arena(a, 5, map.union + U_BUILD)?;
    a.lsl_imm64(2, 4, 1)?;
    a.add_reg64(5, 5, 2)?;
    for _ in 0..(MAX_WIDTH / 8) {
        ldr_q_post(a, 0, 1, 16);
        for lane in 0..8 {
            st1_h_post(a, 0, lane, 5, 8);
        }
    }
    a.add_imm64(3, 3, 8)?;
    a.add_imm64(4, 4, 1)?;
    a.b(next)?;
    a.bind(done)?;
    guest(a, 1, tmap.values)?;
    arena(a, 2, map.union + U_BUILD)?;
    a.mov_imm64(3, m * row)?;
    copy(a, entries.copy, 1, 2, 3)?;
    // Query rows (t, j): q fragments of group·D·2 bytes at the query row
    // stride, packed.
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.mov_imm64(2, LANES * row)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_QUERY)?;
    a.add_reg64(24, 1, 2)?;
    guest(a, 25, tmap.queries)?;
    a.load(Width::Dword, 26, 31, L_QN)?;
    a.load(Width::Dword, 27, 31, L_QUERY_BYTES)?;
    a.mov_imm64(28, LANES * row)?;
    strided_dma(
        a,
        map,
        24,
        25,
        26,
        LANES * row,
        27,
        28,
        false,
        false,
        exits.stalled,
    )
}

/// Load the scale, the KV head's sinks (SINK) and the constants.
fn tensor_registers(a: &mut RngdAssembler) -> Result<(), String> {
    vector_constants(a)?;
    a.load(Width::Dword, 1, 31, L_SCALE)?;
    splat_register(a, SCALE, 1);
    // Sinks kv·group.. as FP32 lanes.
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.lsl_imm64(1, 1, (LANES * 2).trailing_zeros() as u8)?;
    a.load(Width::Dword, 2, 31, L_T_SINKS)?;
    a.add_reg64(1, 1, 2)?;
    ldr_q(a, 0, 1);
    widen(a, SINK[0], SINK[1], 0);
    Ok(())
}

/// Mask byte of the current column ANDed with its availability: X5 ≠ 0
/// selects. X24 walks the mask row, X25 the availability.
fn selected(a: &mut RngdAssembler) -> Result<(), String> {
    a.load(Width::Byte, 5, 24, 0)?;
    a.load(Width::Byte, 6, 25, 0)?;
    a.and_reg64(5, 5, 6)?;
    a.add_imm64(24, 24, 1)?;
    a.add_imm64(25, 25, 1)?;
    a.cmp_imm64(5, 0)
}

/// Softmax of every token of KV head L_KV in batches of [`TOKEN_BATCH`]:
/// score columns in, BF16 probability rows out.
fn tensor_softmax(
    a: &mut RngdAssembler,
    plan: &AttentionPlan,
    map: &Arena,
    tmap: &TensorMap,
    entries: Entries,
    exits: Exits,
) -> Result<(), String> {
    let m = plan.max_columns;
    let column = TOKEN_BATCH * LANES * 4;
    let rows = TOKEN_BATCH * LANES * m * 2;
    a.store(Width::Dword, 31, 31, L_T_T0)?;
    let (next_batch, batches_done) = (a.label(), a.label());
    a.bind(next_batch)?;
    a.load(Width::Dword, 1, 31, L_T_T0)?;
    a.load(Width::Dword, 2, 31, L_QN)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, batches_done)?;
    // Score columns: M fragments of the batch's tokens × heads FP32.
    a.lsl_imm64(1, 1, (LANES * 4).trailing_zeros() as u8)?;
    guest(a, 24, tmap.scores)?;
    a.add_reg64(24, 24, 1)?;
    arena(a, 25, map.union + U_SCORES)?;
    a.mov_imm64(26, m)?;
    a.load(Width::Dword, 27, 31, L_QN)?;
    a.lsl_imm64(27, 27, (LANES * 4).trailing_zeros() as u8)?;
    a.mov_imm64(28, column)?;
    strided_dma(
        a,
        map,
        24,
        25,
        26,
        column,
        27,
        28,
        false,
        true,
        exits.stalled,
    )?;
    // Mask rows of the batch.
    a.load(Width::Dword, 1, 31, L_T_T0)?;
    a.mov_imm64(2, m)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_MASK)?;
    a.add_reg64(26, 1, 2)?;
    a.mov_imm64(27, TOKEN_BATCH * m)?;
    stage_span(a, entries.copy, map.union + U_MASK, 26, 27)?;
    a.store(Width::Dword, 0, 31, L_T_MASK)?;
    // Zero probability rows.
    arena(a, 1, map.union + U_PROBABILITIES)?;
    a.emit_word(0x6f00_e412); // movi v18.2d, #0
    a.mov_imm64(2, rows / 32)?;
    let clear = a.label();
    a.bind(clear)?;
    a.emit_word(0xac81_4832); // stp q18, q18, [x1], #32
    a.sub_imm64(2, 2, 1)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, clear)?;
    tensor_registers(a)?;
    // Tokens of the batch.
    a.store(Width::Dword, 31, 31, L_T_TOKEN)?;
    let (next_token, tokens_done) = (a.label(), a.label());
    a.bind(next_token)?;
    a.load(Width::Dword, 21, 31, L_T_TOKEN)?;
    a.cmp_imm64(21, TOKEN_BATCH as u16)?;
    a.b_cond(Condition::Cs, tokens_done)?;
    // Pass 1: s = bf16(dot · scale) in place over the selected columns,
    // peak = the sink then strict >; X26 = one past the last selected.
    let start = |a: &mut RngdAssembler| -> Result<(), String> {
        arena(a, 23, map.union + U_SCORES)?;
        a.lsl_imm64(1, 21, (LANES * 4).trailing_zeros() as u8)?;
        a.add_reg64(23, 23, 1)?;
        a.load(Width::Dword, 24, 31, L_T_MASK)?;
        a.mov_imm64(1, m)?;
        a.mul_reg64(1, 21, 1)?;
        a.add_reg64(24, 24, 1)?;
        arena(a, 25, map.valid)
    };
    start(a)?;
    a.emit_word(three(0x4ea0_1c00, PEAK[0], SINK[0], SINK[0]));
    a.emit_word(three(0x4ea0_1c00, PEAK[1], SINK[1], SINK[1]));
    a.mov_imm64(26, 0)?;
    a.mov_imm64(22, 0)?;
    let (next, done, skip) = (a.label(), a.label(), a.label());
    a.bind(next)?;
    a.cmp_imm64(22, m as u16)?;
    a.b_cond(Condition::Cs, done)?;
    selected(a)?;
    a.b_cond(Condition::Eq, skip)?;
    a.emit_word(0xad40_06e0); // ldp q0, q1, [x23]
    a.emit_word(three(0x6e20_dc00, 0, 0, SCALE));
    a.emit_word(three(0x6e20_dc00, 1, 1, SCALE));
    round_bf16(a, 0, 6);
    round_bf16(a, 1, 7);
    a.emit_word(0xad00_06e0); // stp q0, q1, [x23]
    for (score, peak) in [(0, PEAK[0]), (1, PEAK[1])] {
        a.emit_word(three(0x6ea0_e400, 2, score, peak)); // fcmgt
        a.emit_word(three(0x6ea0_1c00, peak, score, 2)); // bit
    }
    a.add_imm64(26, 22, 1)?;
    a.bind(skip)?;
    a.add_imm64(23, 23, column as u16)?;
    a.add_imm64(22, 22, 1)?;
    a.b(next)?;
    a.bind(done)?;
    // den = exp(sink − peak).
    a.emit_word(three(0x4ea0_d400, 2, SINK[0], PEAK[0]));
    a.emit_word(three(0x4ea0_d400, 3, SINK[1], PEAK[1]));
    exp8(a, &ELEMENTWISE_EXP, [2, 3]);
    a.emit_word(three(0x4ea0_1c00, DEN[0], 2, 2));
    a.emit_word(three(0x4ea0_1c00, DEN[1], 3, 3));
    // Pass 2: w = exp(s − peak) in place, den += w in column order.
    start(a)?;
    a.mov_imm64(22, 0)?;
    let (next, done, skip) = (a.label(), a.label(), a.label());
    a.bind(next)?;
    a.cmp_reg64(22, 26)?;
    a.b_cond(Condition::Cs, done)?;
    selected(a)?;
    a.b_cond(Condition::Eq, skip)?;
    a.emit_word(0xad40_0ee2); // ldp q2, q3, [x23]
    a.emit_word(three(0x4ea0_d400, 2, 2, PEAK[0]));
    a.emit_word(three(0x4ea0_d400, 3, 3, PEAK[1]));
    exp8(a, &ELEMENTWISE_EXP, [2, 3]);
    a.emit_word(three(0x4e20_d400, DEN[0], DEN[0], 2));
    a.emit_word(three(0x4e20_d400, DEN[1], DEN[1], 3));
    a.emit_word(0xad00_0ee2); // stp q2, q3, [x23]
    a.bind(skip)?;
    a.add_imm64(23, 23, column as u16)?;
    a.add_imm64(22, 22, 1)?;
    a.b(next)?;
    a.bind(done)?;
    // Pass 3: p = bf16(w / den) into row (t, j) column c.
    start(a)?;
    arena(a, 27, map.union + U_PROBABILITIES)?;
    a.mov_imm64(1, LANES * m * 2)?;
    a.mul_reg64(1, 21, 1)?;
    a.add_reg64(27, 27, 1)?;
    a.mov_imm64(22, 0)?;
    let (next, done, skip) = (a.label(), a.label(), a.label());
    a.bind(next)?;
    a.cmp_reg64(22, 26)?;
    a.b_cond(Condition::Cs, done)?;
    selected(a)?;
    a.b_cond(Condition::Eq, skip)?;
    a.emit_word(0xad40_0ee2); // ldp q2, q3, [x23]
    a.emit_word(three(0x6e20_fc00, 2, 2, DEN[0])); // fdiv
    a.emit_word(three(0x6e20_fc00, 3, 3, DEN[1]));
    narrow(a, 2, 3, 16, 7);
    for lane in 0..LANES as u8 {
        umov_h(a, 5, 16, lane);
        a.store(Width::Half, 5, 27, (u64::from(lane) * m * 2) as u32)?;
    }
    a.bind(skip)?;
    a.add_imm64(23, 23, column as u16)?;
    a.add_imm64(27, 27, 2)?;
    a.add_imm64(22, 22, 1)?;
    a.b(next)?;
    a.bind(done)?;
    a.load(Width::Dword, 21, 31, L_T_TOKEN)?;
    a.add_imm64(21, 21, 1)?;
    a.store(Width::Dword, 21, 31, L_T_TOKEN)?;
    a.b(next_token)?;
    a.bind(tokens_done)?;
    // Probability rows of the batch out.
    a.load(Width::Dword, 1, 31, L_T_T0)?;
    a.mov_imm64(2, LANES * m * 2)?;
    a.mul_reg64(1, 1, 2)?;
    a.mov_imm64(2, tmap.probabilities)?;
    a.add_reg64(1, 1, 2)?;
    a.add_reg64(1, 1, 20)?;
    arena(a, 2, map.union + U_PROBABILITIES)?;
    a.mov_imm64(3, rows)?;
    copy(a, entries.copy, 1, 2, 3)?;
    a.load(Width::Dword, 1, 31, L_T_T0)?;
    a.add_imm64(1, 1, TOKEN_BATCH as u16)?;
    a.store(Width::Dword, 1, 31, L_T_T0)?;
    a.b(next_batch)?;
    a.bind(batches_done)
}

/// Output rows: every KV head's FP32 sums of a token batch rounded into the
/// batch's BF16 rows, one copy out per batch.
fn tensor_output(
    a: &mut RngdAssembler,
    map: &Arena,
    tmap: &TensorMap,
    entries: Entries,
) -> Result<(), String> {
    let sums = TOKEN_BATCH * LANES * MAX_WIDTH * 4;
    a.store(Width::Dword, 31, 31, L_T_T0)?;
    let (next_batch, batches_done) = (a.label(), a.label());
    a.bind(next_batch)?;
    a.load(Width::Dword, 1, 31, L_T_T0)?;
    a.load(Width::Dword, 2, 31, L_QN)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, batches_done)?;
    a.store(Width::Dword, 31, 31, L_KV)?;
    let (next_kv, kv_done) = (a.label(), a.label());
    a.bind(next_kv)?;
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.load(Width::Dword, 2, 31, L_KVH)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, kv_done)?;
    // Sums of tokens t0.. of KV head kv: (kv·q + t0)·group·D FP32.
    a.load(Width::Dword, 2, 31, L_QN)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_T_T0)?;
    a.add_reg64(1, 1, 2)?;
    a.mov_imm64(2, LANES * MAX_WIDTH * 4)?;
    a.mul_reg64(1, 1, 2)?;
    a.mov_imm64(2, tmap.outputs)?;
    a.add_reg64(2, 2, 1)?;
    a.add_reg64(2, 2, 20)?;
    arena(a, 1, map.union + U_SUMS)?;
    a.mov_imm64(3, sums)?;
    copy(a, entries.copy, 1, 2, 3)?;
    vector_constants(a)?;
    // Token t of the batch: row t of the rows at kv·group·D·2.
    arena(a, 1, map.union + U_SUMS)?;
    a.load(Width::Dword, 4, 31, L_KV)?;
    a.lsl_imm64(4, 4, (LANES * MAX_WIDTH * 2).trailing_zeros() as u8)?;
    arena(a, 3, map.union + U_ROWS)?;
    a.add_reg64(3, 3, 4)?;
    a.load(Width::Dword, 5, 31, L_QUERY_BYTES)?;
    a.mov_imm64(4, TOKEN_BATCH)?;
    let token = a.label();
    a.bind(token)?;
    a.mov_reg64(2, 3)?;
    a.mov_imm64(6, LANES * MAX_WIDTH / 8)?;
    let lanes = a.label();
    a.bind(lanes)?;
    ldp_q_post(a, 0, 1, 1);
    narrow(a, 0, 1, 16, 7);
    str_q_post(a, 16, 2, 16);
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, lanes)?;
    a.add_reg64(3, 3, 5)?;
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, token)?;
    a.load(Width::Dword, 1, 31, L_KV)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, L_KV)?;
    a.b(next_kv)?;
    a.bind(kv_done)?;
    a.load(Width::Dword, 3, 31, L_QUERY_BYTES)?;
    a.load(Width::Dword, 1, 31, L_T_T0)?;
    a.mul_reg64(1, 1, 3)?;
    a.load(Width::Dword, 2, 31, L_OUTPUT)?;
    a.add_reg64(1, 1, 2)?;
    a.mov_imm64(2, TOKEN_BATCH)?;
    a.mul_reg64(3, 3, 2)?;
    arena(a, 2, map.union + U_ROWS)?;
    copy(a, entries.copy, 1, 2, 3)?;
    a.load(Width::Dword, 1, 31, L_T_T0)?;
    a.add_imm64(1, 1, TOKEN_BATCH as u16)?;
    a.store(Width::Dword, 1, 31, L_T_T0)?;
    a.b(next_batch)?;
    a.bind(batches_done)
}

// ---------------------------------------------------------------------------
// Selection by execution.

/// One generated attention problem in the source word order.
#[derive(Clone, Debug)]
pub(crate) struct AttentionCase {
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
    #[allow(
        clippy::too_many_arguments,
        reason = "each argument is one independent input of this step, and a \
                  bundle of them would only rename them"
    )]
    pub fn generate(
        seed: u64,
        batch: usize,
        queries: usize,
        gather_width: usize,
        mask_width: usize,
        query_heads: usize,
        kv_heads: usize,
        head_width: usize,
        window: usize,
        slots: usize,
    ) -> Self {
        let mut g = Generator::new(seed);
        let values =
            |count: usize, scale: f32, g: &mut Generator| -> Vec<u16> {
                (0..count).map(|_| bf16_bits(g.unit() * scale)).collect()
            };
        let query =
            values(batch * queries * query_heads * head_width, 1.0, &mut g);
        let keys = values(slots * kv_heads * head_width, 1.0, &mut g);
        let cache_values = values(slots * kv_heads * head_width, 1.0, &mut g);
        let sinks = values(query_heads, 2.0, &mut g);
        let gather = (0..batch * gather_width)
            .map(|index| {
                // Mostly consecutive slots with a padding entry now and then.
                if g.below(9) == 0 {
                    -1
                } else {
                    ((index * 3 + 1) % slots) as i32
                }
            })
            .collect();
        let mask = (0..batch * queries * mask_width)
            .map(|_| u8::from(g.below(5) != 0))
            .collect();
        Self {
            batch,
            queries,
            gather_width,
            mask_width,
            query_heads,
            kv_heads,
            head_width,
            scale: 0.125,
            window,
            slots,
            query,
            gather,
            keys,
            values: cache_values,
            mask,
            sinks,
        }
    }
}

fn read_bf16(values: &[u16], index: usize) -> f32 {
    bf16_value(values[index])
}

fn exp(value: f32) -> f32 {
    wasm_direct_core::math::elementary::exponential(f64::from(value))
}

/// The source `attend` over one case: BF16 output [B·q, Qh·D].
pub fn reference(case: &AttentionCase) -> Vec<u16> {
    let (b, q, gw, mw) =
        (case.batch, case.queries, case.gather_width, case.mask_width);
    let (qh, kvh, d) = (case.query_heads, case.kv_heads, case.head_width);
    let group = qh / kvh;
    let (kv_width, query_width) = (kvh * d, qh * d);
    let lead = gw.saturating_sub(q);
    let mut output = vec![0_u16; b * q * query_width];
    let mut scores = vec![0.0_f32; mw];
    for sequence in 0..b {
        for row in 0..q {
            let origin = if case.window == 0 || mw >= gw {
                0
            } else {
                (lead + (row / case.window) * case.window)
                    .saturating_sub(case.window)
                    .min(gw - mw)
            };
            let line = sequence * q + row;
            let selected = |column: usize| -> Option<usize> {
                let entry = origin + column;
                if entry >= gw || case.mask[line * mw + column] == 0 {
                    return None;
                }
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
                                dot += read_bf16(
                                    &case.query,
                                    line * query_width + head * d + lane,
                                ) * read_bf16(
                                    &case.keys,
                                    slot * kv_width + kv * d + lane,
                                );
                            }
                            bf16_round(dot * case.scale)
                        }
                        None => f32::NEG_INFINITY,
                    };
                    if *score > peak {
                        peak = *score;
                    }
                }
                let mut denominator = exp(sink - peak);
                for score in scores.iter_mut() {
                    let weight = exp(*score - peak);
                    *score = weight;
                    denominator += weight;
                }
                for score in scores.iter_mut() {
                    *score = bf16_round(*score / denominator);
                }
                for lane in 0..d {
                    let mut sum = 0.0_f32;
                    for (column, &score) in scores.iter().enumerate() {
                        if let Some(slot) = selected(column) {
                            sum += score
                                * read_bf16(
                                    &case.values,
                                    slot * kv_width + kv * d + lane,
                                );
                        }
                    }
                    output[line * query_width + head * d + lane] =
                        bf16_bits(sum);
                }
            }
        }
    }
    output
}

fn bytes16(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Run `record` as `attend(words)` on `case`.
pub(crate) fn run_attention(
    probe: &mut Probe,
    record: u32,
    case: &AttentionCase,
) -> Option<Vec<u16>> {
    let gather: Vec<u8> =
        case.gather.iter().flat_map(|v| v.to_le_bytes()).collect();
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
    words.extend(
        [
            case.batch,
            case.queries,
            case.gather_width,
            case.mask_width,
            case.query_heads,
            case.kv_heads,
            case.head_width,
        ]
        .map(|v| v as u64),
    );
    words.push(u64::from(case.scale.to_bits()));
    words.push(case.window as u64);
    let words = probe
        .place(
            &words
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<_>>(),
        )
        .ok()?;
    probe.call(record, &[words])?;
    let bytes = probe.read(addresses[6], 2 * rows).ok()?;
    Some(
        bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect(),
    )
}

/// The selection cases: a full mask (M = G) and a sliding mask (M < G,
/// window 2), two sequences of three query rows, four query heads over two
/// KV heads of width 16, each against [`reference`].
fn attention_case(probe: &mut Probe, record: u32) -> Option<bool> {
    let full = AttentionCase::generate(
        0x5a71 + u64::from(record),
        2,
        3,
        10,
        10,
        4,
        2,
        16,
        0,
        24,
    );
    let sliding = AttentionCase::generate(
        0x5a72 + u64::from(record),
        2,
        3,
        7,
        5,
        4,
        2,
        16,
        2,
        24,
    );
    Some(
        run_attention(probe, record, &full)? == reference(&full)
            && run_attention(probe, record, &sliding)? == reference(&sliding),
    )
}

/// The attention records of a closure: one integer argument, the
/// exponential reached, the generated cases equal to [`reference`].
pub(crate) fn find_attention(
    image: &polytime::RuntimeImage,
    polyasm: &[u8],
    closure: &[u32],
) -> Vec<u32> {
    let polyasm = std::sync::Arc::new(polyasm.to_vec());
    let mut found = Vec::new();
    for &record in closure {
        let Some(shape) = signature(image, record) else {
            continue;
        };
        if shape.integers != 1 || shape.floats != 0 || shape.returns != 0 {
            continue;
        }
        let opcodes = reached_opcodes(image, record);
        if !(opcodes.contains(&Opcode::Fexp32)
            && opcodes.contains(&Opcode::Fmul32))
        {
            continue;
        }
        if run_case(&polyasm, CASE_LIMIT, move |probe| {
            attention_case(probe, record)
        }) {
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
    fn name(&self) -> &str {
        "sink attention"
    }

    fn stage_key(&self) -> Option<&str> {
        Some("attention")
    }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        let plan = stage_plan(context);
        let mut bodies = Vec::new();
        let mut workspace_bytes = 0;
        for record in stage_records(context) {
            let task = emit_attention(&plan, context.workspace_offset)?;
            workspace_bytes = plan.workspace_bytes()?;
            bodies.push(LeafBody {
                record,
                task,
                native_stack_bytes: plan.stack_bytes(),
            });
        }
        Ok(LeafLowered {
            bodies,
            workspace_bytes,
        })
    }
}

/// The stage's `attention` object: `max_columns`.
fn stage_plan(context: &LeafContext<'_>) -> AttentionPlan {
    let mut plan = AttentionPlan {
        phases: context.phases,
        ..AttentionPlan::default()
    };
    if let Some(columns) = context
        .stage
        .get("attention")
        .and_then(|object| object.get("max_columns"))
        .and_then(|value| value.as_u64())
    {
        plan.max_columns = columns;
    }
    plan
}

/// Attention records of the stage: the stage root that only forwards its
/// words keeps its body when the record it calls answers the cases.
fn stage_records(context: &LeafContext<'_>) -> Vec<u32> {
    let mut records =
        find_attention(context.image, context.polyasm_bytes, context.closure);
    if records.len() > 1 {
        records.retain(|&record| record != context.root_record);
    }
    records
}
