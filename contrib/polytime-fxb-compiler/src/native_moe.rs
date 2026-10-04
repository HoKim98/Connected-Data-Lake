//! Expert mixture of the GPT-OSS stages: the source `mixture` record
//! (output projection, residual, post-attention RMSNorm, router, top-k
//! selection with softmax over the selected scores, MXFP4 SwiGLU experts,
//! weighted combination, residual) as one device body with expert dispatch.
//!
//! The source runs the experts token by token. The body runs them expert by
//! expert over a block of tokens: every token row an expert receives joins
//! one gathered matrix, the expert's three MXFP4 planes dequantize once per
//! block through the embedded [`native_mxfp4::emit_dequantize`] callable and
//! the embedded [`native_matmul`] body forms all its rows at once. Each
//! (token, rank) result row keeps the source rounding `bf16(bf16(d + b) · w)`
//! in a stash, and the combination adds a token's stash rows in rank order
//! from 0.0, as the source's `total` does, so the dispatch order leaves the
//! values unchanged.
//!
//! The core passes run on the lead PE's Advanced SIMD unit over SCM row
//! groups that the embedded [`crate::native_copy`] routine stages:
//!
//! | pass | values |
//! |---|---|
//! | residual | `out = bf16(h + bf16(p + b_o))` |
//! | RMSNorm | column-order FP32 `Σx²`, `inv = 1/sqrt(Σ/H + ε)`, `bf16((x·inv)·γ)` |
//! | router | `s = bf16(r + b_r)`, top-k by `total_cmp`, ties to the lower expert |
//! | weights | `w = bf16(exp(s − s_max) / Σ exp)` over the selected scores |
//! | SwiGLU | `bf16(min(g, L)/(1 + exp(−α·min(g, L))) · (clamp(u, −L, L) + 1))` |
//! | combine | `out = bf16(out + bf16(Σ_k stash_k))` |
//!
//! Matrix sums follow the device's FP32 order and the exponential is
//! [`native_core::exp8`] (1 ulp against the binary64 reference); every
//! other step rounds where the source rounds.
//!
//! The `Mixture` argument is a by-reference record; the lowering reads its
//! field offsets by running the closure's reader record on the interpreter
//! (`reader_layout`), and selects the mixture record by running a generated
//! case against [`reference`].

use polyasm_format::{executable::Opcode, ir::Program as _};

use crate::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
    native_core::{self, ELEMENTWISE_EXP, exp8, three, widen},
    native_matmul::{self, MatmulArguments, MatmulPlan, MatrixOutput, Placement},
    native_mxfp4,
    native_probe::{CASE_LIMIT, Generator, Probe, bf16_bits, bf16_round, bf16_value, reached_opcodes,
        run_case, signature},
};

/// Compile-time geometry of one mixture body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoePlan {
    pub hidden: u64,
    pub intermediate: u64,
    /// Query heads × head width: the output projection's K.
    pub query_width: u64,
    pub experts: u64,
    pub active: u64,
    /// Token rows of one dispatch block.
    pub tokens: u64,
    pub pes: usize,
    /// Experts spread over several chips.
    pub shard: Option<Shard>,
    /// Under a [`Shard`], the output projection's input columns (weighted_v
    /// and O weight columns) split over the chips: `query_width` is one
    /// chip's columns, and the chips add their FP32 partial products in chip
    /// order before the O bias.
    pub query_split: bool,
}

impl Default for MoePlan {
    /// GPT-OSS-120B: H 2880, I 2880, 64 × 64 query width, 128 experts, 4 active.
    fn default() -> Self {
        Self { hidden: 2880, intermediate: 2880, query_width: 4096, experts: 128, active: 4,
            tokens: 128, pes: 4, shard: None, query_split: false }
    }
}

/// Expert placement of a mixture body that every chip of a stage runs.
///
/// Chip `c` holds experts `c·slice .. min((c+1)·slice, E)`: its expert
/// planes and biases are those rows of the loader's chip-split ports. Each
/// chip computes the shared passes (output projection, residual, RMSNorm,
/// router, selection) for every token and the stash rows of its own
/// experts; the chips then exchange their stash rows through PE peer DMA
/// and every chip adds a token's rows in rank order, so each chip ends with
/// the source's output rows.
///
/// Exchange area in the shared block, per parity `p` of the exchange
/// sequence and source chip `s`: the stash region at
/// `(p·chips + s)·region`, then the 64-byte flag at
/// `2·chips·region + (p·chips + s)·64`. A chip sends its stash rows and
/// then its token into its own region and flag of every peer, waits for
/// every peer's token in its own flags, clears them, and reads the peers'
/// rows from its regions. Alternating parities keep a region's rows until
/// every reader has added them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shard {
    pub chips: u64,
    /// Experts per chip.
    pub slice: u64,
    /// Guest offset of the placement words ([`crate::descriptor::ChipPlacement`]).
    pub words: u64,
    /// Offset of this body's exchange area in the shared block.
    pub area: u64,
    /// Nonzero tag of the exchange tokens.
    pub tag: u32,
}

/// PE runtime slot of `peer_dma(source, destination, bytes)`, which answers
/// a request identity, and of `yield_task(code, 0, 0)`, which with code
/// `0x300 | identity` returns once that request completes. The supplied GPT
/// mid image (`mid_tokenwise_moe_tw4` PE text `0x1aa40..0x1aa64`) issues the
/// same yield and continues without reading its return value.
const PEER_DMA_SLOT: u32 = 0x4f90;
const YIELD_SLOT: u32 = 0x4fc0;
const CALLBACK_PAGE: u64 = 0xfb000;
/// PE address of local HBM and of the peer windows: chip `v` of `n` chips
/// appears at `(REMOTE_WINDOWS + n + v·((16 − n)/n)) << 32`, plus the
/// 32-bit task offset of a shared block.
const LOCAL_HBM: u64 = 0xc0_0000_0000;
const REMOTE_WINDOWS: u64 = 0x80;
const WINDOW_SLOTS: u64 = 16;
/// Flag polls before a missing peer token reports a stall.
const FLAG_POLLS: u64 = 1 << 32;

impl Shard {
    fn region_bytes(&self, plan: &MoePlan) -> u64 {
        round256(plan.tokens * plan.active * plan.hidden * 2)
    }

    fn flags_offset(&self, plan: &MoePlan) -> u64 { 2 * self.chips * self.region_bytes(plan) }

    /// Shared-block bytes of the exchange area.
    pub fn exchange_bytes(&self, plan: &MoePlan) -> u64 {
        round256(self.flags_offset(plan) + 2 * self.chips * 64)
    }

    /// Peer-window address of the shared block of chip `peer`, less the
    /// local HBM base: add a local shared-block address.
    fn window(&self, peer: u64) -> Result<u64, String> {
        let chips = self.chips;
        if chips < 2 || chips > WINDOW_SLOTS / 2 || peer >= chips {
            return Err(format!("peer window of chip {peer} among {chips} chips"));
        }
        Ok(((REMOTE_WINDOWS + chips + peer * ((WINDOW_SLOTS - chips) / chips)) << 32)
            .wrapping_sub(LOCAL_HBM))
    }
}

/// Byte offsets of the `Mixture` fields in source order: tokens, hidden,
/// intermediate, query heads, KV heads, head width, experts, active,
/// epsilon, alpha, limit, pitch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShapeLayout(pub [u32; 12]);

const F_TOKENS: usize = 0;
const F_HIDDEN: usize = 1;
const F_INTERMEDIATE: usize = 2;
const F_QUERY_HEADS: usize = 3;
const F_HEAD_WIDTH: usize = 5;
const F_EXPERTS: usize = 6;
const F_ACTIVE: usize = 7;
const F_EPSILON: usize = 8;
const F_ALPHA: usize = 9;
const F_LIMIT: usize = 10;
const F_PITCH: usize = 11;
/// FP32 fields of the record; the others are 64-bit integers.
const FLOAT_FIELDS: [usize; 3] = [F_EPSILON, F_ALPHA, F_LIMIT];

/// Rows of one SCM stage group.
const GROUP: u64 = 2;
const EMPTY_SLOT: u64 = 0xffff_ffff;
/// Most active experts a token takes in one body.
const MAX_ACTIVE: u64 = 8;

// Frame: X19..X30 at 0, q8..q15 at 96, then the locals.
const QSAVE: u32 = 96;
const L_WORDS: u32 = 224;
const L_OUTPUT: u32 = 232;
const L_SHAPE: u32 = 240;
const L_T: u32 = 248;
const L_EPS: u32 = 256;
const L_ALPHA: u32 = 264;
const L_LIMIT: u32 = 272;
const L_PITCH: u32 = 280;
const L_T0: u32 = 288;
const L_TB: u32 = 296;
const L_E: u32 = 304;
const L_COUNT: u32 = 312;
const L_FIRST: u32 = 320;
const L_J: u32 = 328;
/// First and end expert of this chip.
const L_LO: u32 = 336;
const L_ARENA: u32 = 344;
const L_TOKEN: u32 = 352;
const L_STATUS: u32 = 360;
const L_HI: u32 = 368;
/// Token of the current exchange.
const L_EXCHANGE: u32 = 376;
/// Guest offsets of the sixteen mixture operands (words 0..15).
const PORTS: u32 = 384;
/// Register file of the embedded matrix body: X, W, Y, M, N, K.
const RF: u32 = 512;
/// Register file of the embedded dequantization.
const DQ: u32 = 560;
const LOCALS: u32 = 640;

/// SCM arena offsets for one plan.
#[derive(Clone, Copy, Debug)]
struct Arena {
    buf0: u64,
    buf1: u64,
    buf2: u64,
    buf3: u64,
    /// FP32 partial rows of the other chips under `query_split`.
    buf4: u64,
    row0: u64,
    row1: u64,
    router_bias: u64,
    scores: u64,
    keys: u64,
    routes: u64,
    route_count: u64,
    counts: u64,
    offsets: u64,
    cursor: u64,
    entries: u64,
    zero: u64,
    descriptor: u64,
    bytes: u64,
}

/// Linear-memory workspace offsets for one plan.
#[derive(Clone, Copy, Debug)]
struct Workspace {
    projected: u64,
    normalized: u64,
    scores: u64,
    gathered: u64,
    up: u64,
    gate: u64,
    activated: u64,
    down: u64,
    stash: u64,
    dequantized: u64,
    matrix: u64,
    bytes: u64,
}

fn round256(bytes: u64) -> u64 { bytes.next_multiple_of(256) }

impl MoePlan {
    fn padded_hidden(&self) -> u64 { native_mxfp4::padded_columns(self.hidden) }
    fn padded_intermediate(&self) -> u64 { native_mxfp4::padded_columns(self.intermediate) }

    fn check(&self) -> Result<(), String> {
        let ok = self.hidden % 64 == 0 && self.intermediate % 64 == 0 && self.query_width % 8 == 0
            && self.experts > 0 && self.experts % 4 == 0 && self.experts <= 1024
            && (1..=MAX_ACTIVE).contains(&self.active) && self.active <= self.experts
            && self.tokens > 0 && self.tokens <= 1024 && (1..=4).contains(&self.pes)
            && self.hidden <= 0xffff && self.intermediate <= 0xffff;
        let shard_ok = self.shard.is_none_or(|shard| shard.chips >= 2 && shard.slice > 0
            && shard.slice * shard.chips >= self.experts && shard.tag != 0
            && shard.words % 256 == 0 && shard.area % 256 == 0)
            // An FP32 partial row fits the region of a stash row block.
            && (!self.query_split || (self.shard.is_some() && self.active >= 2));
        if ok && shard_ok { Ok(()) }
        else { Err(format!("mixture geometry {self:?} outside the device form")) }
    }

    fn widths(&self) -> Vec<u64> {
        let mut widths = vec![self.query_width, self.hidden, self.padded_hidden(),
            self.padded_intermediate()];
        widths.sort_unstable();
        widths.dedup();
        widths
    }

    fn matmul_plan(&self) -> MatmulPlan {
        MatmulPlan { placement: Placement { fused_pes: self.pes as u8 }, ..MatmulPlan::default() }
    }

    fn arena(&self) -> Arena {
        let wide = self.hidden.max(self.intermediate);
        let mut at = 0;
        let mut take = |bytes: u64| { let start = at; at = round256(at + bytes); start };
        let buf0 = take((GROUP * wide * 4).max(self.active * self.hidden * 2));
        let buf1 = take(GROUP * wide * 2);
        let buf2 = take(GROUP * wide * 2);
        let buf3 = take(GROUP * self.intermediate * 4);
        let buf4 = take(GROUP * self.hidden * 4);
        let row0 = take(2 * 2 * wide);
        let row1 = take(2 * 2 * wide);
        let router_bias = take(2 * self.experts);
        let scores = take(4 * self.experts);
        let keys = take(8 * self.experts);
        let routes = take(8 * self.tokens * self.active);
        let route_count = take(8 * self.tokens);
        let counts = take(8 * self.experts);
        let offsets = take(8 * self.experts);
        let cursor = take(8 * self.experts);
        let entries = take(8 * self.tokens * self.active);
        let zero = take(256);
        let descriptor = take(256);
        Arena { buf0, buf1, buf2, buf3, buf4, row0, row1, router_bias, scores, keys, routes,
            route_count, counts, offsets, cursor, entries, zero, descriptor, bytes: at }
    }

    fn workspace(&self, base: u64) -> Result<Workspace, String> {
        let (t, h, i) = (self.tokens, self.hidden, self.intermediate);
        let mut at = base;
        let mut take = |bytes: u64| { let start = at; at = round256(at + bytes); start };
        let projected = take(4 * t * h);
        let normalized = take(2 * t * h);
        let scores = take(4 * t * self.experts);
        let gathered = take(2 * t * self.padded_hidden());
        let up = take(4 * t * i);
        let gate = take(4 * t * i);
        let activated = take(2 * t * self.padded_intermediate());
        let down = take(4 * t * h);
        let stash = take(2 * t * self.active * h);
        let dequantized = take(2 * h.max(i) * self.padded_hidden().max(self.padded_intermediate()));
        let matrix = take(native_matmul::workspace_bytes_planned(&self.widths(), MatrixOutput::F32,
            self.matmul_plan())?);
        Ok(Workspace { projected, normalized, scores, gathered, up, gate, activated, down, stash,
            dequantized, matrix, bytes: at - base })
    }

    /// Linear-memory bytes of the body's workspace.
    pub fn workspace_bytes(&self) -> Result<u64, String> { Ok(self.workspace(0)?.bytes) }

    fn frame(&self) -> u32 { (LOCALS + 256 + self.arena().bytes as u32).next_multiple_of(16) }

    /// Native stack of the body and its embedded callables.
    pub fn stack_bytes(&self) -> usize {
        self.frame() as usize + native_matmul::STACK_BYTES
            .max(native_mxfp4::DEQUANTIZE_STACK_BYTES).max(crate::native_copy::STACK_BYTES) + 64
    }
}

// Vector registers: v17 splat 0x7fff, v30 splat 0x10000, v31 splat
// 0xffff0000, v19..v25 the exponential constants (v25 = 1.0), v8 limit,
// v9 −limit, v10 −alpha, v11 the route weight, v12 the inverse RMS.
pub(crate) const MASK: u8 = 31;
const LIMIT: u8 = 8;
const NEG_LIMIT: u8 = 9;
const NEG_ALPHA: u8 = 10;
const WEIGHT: u8 = 11;
const INVERSE: u8 = 12;
const ONE: u8 = 25;

pub(crate) fn splat(a: &mut RngdAssembler, vector: u8, scratch: u8, bits: u32) -> Result<(), String> {
    a.mov_imm64(scratch, u64::from(bits))?;
    a.emit_word(three(0x4e04_0c00, vector, scratch, 0)); // dup v.4s, w
    Ok(())
}

pub(crate) fn splat_register(a: &mut RngdAssembler, vector: u8, register: u8) {
    a.emit_word(three(0x4e04_0c00, vector, register, 0));
}

/// The rounding and exponential constants. Uses X9.
pub(crate) fn vector_constants(a: &mut RngdAssembler) -> Result<(), String> {
    splat(a, native_core::HALF, 9, 0x7fff)?;
    splat(a, native_core::LSB, 9, 0x1_0000)?;
    splat(a, MASK, 9, 0xffff_0000)?;
    native_core::exp_constants(a, &ELEMENTWISE_EXP, 9)
}

/// `v = bf16_round(v)` in FP32 lanes. Clobbers v{scratch}.
pub(crate) fn round_bf16(a: &mut RngdAssembler, v: u8, scratch: u8) {
    a.emit_word(three(0x4e20_1c00, scratch, v, native_core::LSB)); // and
    a.emit_word(three(0x6f30_1400, v, scratch, 0)); // usra v.4s, s.4s, #16
    a.emit_word(three(0x4ea0_8400, v, v, native_core::HALF)); // add v.4s
    a.emit_word(three(0x4e20_1c00, v, v, MASK)); // and
}

pub(crate) fn ldr_q_post(a: &mut RngdAssembler, t: u8, n: u8, bytes: u32) {
    a.emit_word(0x3cc0_0400 | ((bytes & 0x1ff) << 12) | (u32::from(n) << 5) | u32::from(t));
}

pub(crate) fn str_q_post(a: &mut RngdAssembler, t: u8, n: u8, bytes: u32) {
    a.emit_word(0x3c80_0400 | ((bytes & 0x1ff) << 12) | (u32::from(n) << 5) | u32::from(t));
}

pub(crate) fn ldp_q_post(a: &mut RngdAssembler, t1: u8, t2: u8, n: u8) {
    a.emit_word(0xacc1_0000 | (u32::from(t2) << 10) | (u32::from(n) << 5) | u32::from(t1));
}

pub(crate) fn ldr_q(a: &mut RngdAssembler, t: u8, n: u8) { a.emit_word(0x3dc0_0000 | (u32::from(n) << 5) | u32::from(t)); }

/// `vD.8h = bf16(vLo : vHi)` through [`native_core::narrow8`].
pub(crate) fn narrow(a: &mut RngdAssembler, lo: u8, hi: u8, dst: u8, scratch: u8) {
    native_core::narrow8(a, lo, hi, dst, scratch);
}

/// X{dst} = arena + offset. Uses X10 for large offsets.
fn arena(a: &mut RngdAssembler, dst: u8, offset: u64) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, L_ARENA)?;
    if offset == 0 { return Ok(()); }
    if offset < 4096 { return a.add_imm64(dst, dst, offset as u16); }
    a.mov_imm64(10, offset)?;
    a.add_reg64(dst, dst, 10)
}

/// X{dst} = X20 + guest constant `offset`.
fn guest(a: &mut RngdAssembler, dst: u8, offset: u64) -> Result<(), String> {
    a.mov_imm64(dst, offset)?;
    a.add_reg64(dst, dst, 20)
}

/// X{dst} = X20 + port `index` (guest offset of operand word `index`).
fn port(a: &mut RngdAssembler, dst: u8, index: u32) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, PORTS + 8 * index)?;
    a.add_reg64(dst, dst, 20)
}

/// X{dst} = X{src} · constant. Uses X10.
fn scale(a: &mut RngdAssembler, dst: u8, src: u8, factor: u64) -> Result<(), String> {
    a.mov_imm64(10, factor)?;
    a.mul_reg64(dst, src, 10)
}

/// Copy X{bytes} bytes from X{src} to X{dst} through the embedded routine.
pub(crate) fn copy(a: &mut RngdAssembler, entry: Label, dst: u8, src: u8, bytes: u8) -> Result<(), String> {
    a.mov_reg64(11, bytes)?;
    a.mov_reg64(10, src)?;
    a.mov_reg64(9, dst)?;
    native_core::call_copy(a, entry)
}

/// The SCM row of an exponential-free FP32 sum `Σ x²` over `width` BF16
/// elements at X1 into s0, in column order. Uses X1, X5, s1.
fn square_sum(a: &mut RngdAssembler, width: u64) -> Result<(), String> {
    let next = a.label();
    a.emit_word(0x2f00_e400); // movi d0, #0
    a.mov_imm64(6, width)?;
    a.bind(next)?;
    a.load(Width::Half, 5, 1, 0)?;
    a.add_imm64(1, 1, 2)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(1, 5)?;
    a.fmul_s(1, 1, 1)?;
    a.fadd_s(0, 0, 1)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, next)
}

/// Device body of the source `mixture(words, output, workspace, shape)`.
/// Status X0: 0 done; 1 a record value outside the compiled geometry or
/// MXFP4 planes outside the device form; other values from the embedded
/// callables (37 a device stall).
pub fn emit_mixture(plan: &MoePlan, layout: &ShapeLayout, workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    plan.check()?;
    let arena_map = plan.arena();
    let ws = plan.workspace(workspace)?;
    let frame = plan.frame();
    let (h, i, e, act) = (plan.hidden, plan.intermediate, plan.experts, plan.active);
    let (kph, kpi) = (plan.padded_hidden(), plan.padded_intermediate());
    let matrix = native_matmul::emit_callable_planned(MatmulArguments { input: 0, weights: 1,
        output: 2, rows: 3, outputs: 4, columns: 5, input_stride: None, weight_stride: None },
        &plan.widths(), ws.matrix, &[], MatrixOutput::F32, plan.matmul_plan())?;
    let dequantize = native_mxfp4::emit_dequantize(plan.pes)?;

    let mut a = RngdAssembler::new();
    let (copy_entry, matrix_entry, dequantize_entry) = (a.label(), a.label(), a.label());
    let (outside, finished, stalled, returned) = (a.label(), a.label(), a.label(), a.label());
    a.reserve_stack(frame)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for pair in 0..4_u32 { // stp q8+2p, q9+2p, [sp, #QSAVE + 32p]
        let (t1, t2) = (8 + 2 * pair, 9 + 2 * pair);
        a.emit_word(0xad00_0000 | (((QSAVE + 32 * pair) / 16) << 15) | (t2 << 10) | (31 << 5) | t1);
    }
    a.store(Width::Dword, 31, 31, L_STATUS)?;
    for (slot, local) in [(0_u32, L_WORDS), (1, L_OUTPUT)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 19, 24)?;
    a.add_reg64(1, 20, 1)?;
    a.store(Width::Dword, 1, 31, L_SHAPE)?;
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, L_ARENA)?;
    // Operand guest offsets.
    a.load(Width::Dword, 2, 31, L_WORDS)?;
    for index in 0..16_u32 {
        a.load(Width::Dword, 1, 2, 8 * index)?;
        a.store(Width::Dword, 1, 31, PORTS + 8 * index)?;
    }
    // Record values: the compiled geometry, then the runtime scalars.
    a.load(Width::Dword, 2, 31, L_SHAPE)?;
    let field = |a: &mut RngdAssembler, dst: u8, index: usize| -> Result<(), String> {
        if FLOAT_FIELDS.contains(&index) { a.load(Width::Word, dst, 2, layout.0[index]) }
        else { a.load(Width::Dword, dst, 2, layout.0[index]) }
    };
    for (index, expected) in [(F_HIDDEN, h), (F_INTERMEDIATE, i), (F_EXPERTS, e), (F_ACTIVE, act)] {
        field(&mut a, 1, index)?;
        a.mov_imm64(3, expected)?;
        a.cmp_reg64(1, 3)?;
        a.b_cond(Condition::Ne, outside)?;
    }
    field(&mut a, 1, F_QUERY_HEADS)?;
    field(&mut a, 3, F_HEAD_WIDTH)?;
    a.mul_reg64(1, 1, 3)?;
    a.mov_imm64(3, plan.query_width)?;
    a.cmp_reg64(1, 3)?;
    a.b_cond(Condition::Ne, outside)?;
    for (index, local) in [(F_TOKENS, L_T), (F_EPSILON, L_EPS), (F_ALPHA, L_ALPHA),
        (F_LIMIT, L_LIMIT), (F_PITCH, L_PITCH)] {
        field(&mut a, 1, index)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, L_PITCH)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, outside)?;
    a.cmp_imm64(1, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    // This chip's experts: lo = chip · slice, hi = min(lo + slice, E).
    match plan.shard {
        Some(shard) => {
            guest(&mut a, 1, shard.words + crate::descriptor::PLACEMENT_CHIP)?;
            a.load(Width::Dword, 1, 1, 0)?;
            a.mov_imm64(2, shard.chips)?;
            a.cmp_reg64(1, 2)?;
            a.b_cond(Condition::Cs, outside)?;
            scale(&mut a, 1, 1, shard.slice)?;
            a.store(Width::Dword, 1, 31, L_LO)?;
            a.mov_imm64(2, shard.slice)?;
            a.add_reg64(1, 1, 2)?;
            a.mov_imm64(2, e)?;
            a.cmp_reg64(1, 2)?;
            a.csel64(1, 1, 2, Condition::Cc)?;
            a.store(Width::Dword, 1, 31, L_HI)?;
        }
        None => {
            a.store(Width::Dword, 31, 31, L_LO)?;
            a.mov_imm64(1, e)?;
            a.store(Width::Dword, 1, 31, L_HI)?;
        }
    }

    // Zero columns of the gathered and activated matrices past H and I.
    zero_columns(&mut a, &arena_map, ws.gathered, 2 * h, 2 * kph, plan.tokens, stalled)?;
    zero_columns(&mut a, &arena_map, ws.activated, 2 * i, 2 * kpi, plan.tokens, stalled)?;
    // The router bias stays in its own arena row for the call.
    stage_row(&mut a, copy_entry, arena_map.router_bias, 6, 2 * e)?;

    // Token blocks.
    a.store(Width::Dword, 31, 31, L_T0)?;
    let next_block = a.label();
    a.bind(next_block)?;
    a.load(Width::Dword, 1, 31, L_T0)?;
    a.load(Width::Dword, 2, 31, L_T)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, finished)?;
    a.sub_reg64(3, 2, 1)?;
    a.mov_imm64(4, plan.tokens)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, L_TB)?;

    // Output projection: P = weighted_v[t0..] · O^T.
    a.load(Width::Dword, 1, 31, L_T0)?;
    scale(&mut a, 1, 1, 2 * plan.query_width)?;
    a.load(Width::Dword, 2, 31, PORTS)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 3, 31, L_TB)?;
    matrix_call(&mut a, matrix_entry, returned, [Arg::Reg(1), Arg::Port(2), Arg::Const(ws.projected),
        Arg::Reg(3), Arg::Const(h), Arg::Const(plan.query_width)])?;
    // O bias and post-attention gamma: the expert passes reuse these rows.
    stage_row(&mut a, copy_entry, arena_map.row0, 3, 2 * h)?;
    stage_row(&mut a, copy_entry, arena_map.row1, 4, 2 * h)?;
    if let Some(shard) = plan.shard.filter(|_| plan.query_split) {
        exchange(&mut a, plan, &shard, stalled, ws.projected, 4 * h)?;
    }
    residual_norm(&mut a, copy_entry, &arena_map, &ws, plan)?;
    // Router scores S = N · R^T.
    a.load(Width::Dword, 3, 31, L_TB)?;
    matrix_call(&mut a, matrix_entry, returned, [Arg::Const(ws.normalized), Arg::Port(5),
        Arg::Const(ws.scores), Arg::Reg(3), Arg::Const(e), Arg::Const(h)])?;
    route(&mut a, copy_entry, &arena_map, &ws, e, act)?;
    dispatch_lists(&mut a, &arena_map, e, act)?;
    experts(&mut a, Entries { copy: copy_entry, matrix: matrix_entry, dequantize: dequantize_entry },
        &arena_map, &ws, plan, returned, outside)?;
    if let Some(shard) = plan.shard {
        exchange(&mut a, plan, &shard, stalled, ws.stash, 2 * act * h)?;
    }
    combine(&mut a, copy_entry, &arena_map, &ws, plan)?;
    a.load(Width::Dword, 1, 31, L_T0)?;
    a.load(Width::Dword, 2, 31, L_TB)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, L_T0)?;
    a.b(next_block)?;

    a.bind(outside)?;
    a.mov_imm64(0, 1)?;
    a.b(returned)?;
    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.b(returned)?;
    a.bind(stalled)?;
    a.mov_imm64(0, 37)?;
    a.bind(returned)?;
    for pair in 0..4_u32 { // ldp q8+2p, q9+2p, [sp, #QSAVE + 32p]
        let (t1, t2) = (8 + 2 * pair, 9 + 2 * pair);
        a.emit_word(0xad40_0000 | (((QSAVE + 32 * pair) / 16) << 15) | (t2 << 10) | (31 << 5) | t1);
    }
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(frame)?;
    a.ret(30)?;
    native_core::append_copy(&mut a, copy_entry)?;
    native_mxfp4::append_callable(&mut a, dequantize_entry, &dequantize)?;
    native_mxfp4::append_callable(&mut a, matrix_entry, &matrix)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

#[derive(Clone, Copy)]
struct Entries { copy: Label, matrix: Label, dequantize: Label }

/// One register-file entry of an embedded call.
#[derive(Clone, Copy)]
enum Arg { Reg(u8), Port(u32), Const(u64) }

fn fill_slots(a: &mut RngdAssembler, base: u32, args: &[Arg]) -> Result<(), String> {
    for (slot, arg) in args.iter().enumerate() {
        let offset = base + 8 * slot as u32;
        match *arg {
            Arg::Reg(register) => a.store(Width::Dword, register, 31, offset)?,
            Arg::Port(index) => {
                a.load(Width::Dword, 9, 31, PORTS + 8 * index)?;
                a.store(Width::Dword, 9, 31, offset)?;
            }
            Arg::Const(value) => {
                a.mov_imm64(9, value)?;
                a.store(Width::Dword, 9, 31, offset)?;
            }
        }
    }
    Ok(())
}

/// Call the matrix body; a nonzero status returns it.
fn matrix_call(a: &mut RngdAssembler, entry: Label, returned: Label, args: [Arg; 6])
    -> Result<(), String>
{
    fill_slots(a, RF, &args)?;
    a.add_imm64(19, 31, RF as u16)?;
    a.bl(entry)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Ne, returned)
}

/// Call the dequantization; status 1 goes to `outside`, others return.
fn dequantize_call(a: &mut RngdAssembler, entry: Label, returned: Label, outside: Label,
    args: [Arg; 7]) -> Result<(), String>
{
    fill_slots(a, DQ, &args)?;
    a.add_imm64(19, 31, DQ as u16)?;
    a.bl(entry)?;
    let done = a.label();
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.cmp_imm64(0, 1)?;
    a.b_cond(Condition::Eq, outside)?;
    a.b(returned)?;
    a.bind(done)
}

/// Stage `bytes` of operand `index` into the arena at `offset`.
fn stage_row(a: &mut RngdAssembler, entry: Label, offset: u64, index: u32, bytes: u64)
    -> Result<(), String>
{
    arena(a, 1, offset)?;
    port(a, 2, index)?;
    a.mov_imm64(3, bytes)?;
    copy(a, entry, 1, 2, 3)
}

/// Clean [X{address}, +bytes) to the point of coherency. Uses X8..X11.
pub(crate) fn clean(a: &mut RngdAssembler, address: u8, bytes: u64) -> Result<(), String> {
    a.emit_word(0xd53b_002a); // mrs x10, ctr_el0
    a.lsr_imm64(10, 10, 16)?;
    a.mov_imm64(11, 15)?;
    a.and_reg64(10, 10, 11)?;
    a.mov_imm64(11, 4)?;
    a.emit_word(0x9aca_216a); // lslv x10, x11, x10
    a.sub_imm64(11, 10, 1)?;
    a.mov_imm64(8, u64::MAX)?;
    a.eor_reg64(11, 11, 8)?;
    a.and_reg64(8, address, 11)?;
    a.mov_imm64(9, bytes)?;
    a.add_reg64(9, address, 9)?;
    let (next, done) = (a.label(), a.label());
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(8, 9)?;
    a.b_cond(Condition::Cs, done)?;
    a.dc_cvac(8)?;
    a.add_reg64(8, 8, 10)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}

/// Zero bytes [from, pitch) of `rows` rows at guest `base` with one tensor
/// DMA from the arena's zero row (32-byte fragments, stride-0 source rows).
fn zero_columns(a: &mut RngdAssembler, arena_map: &Arena, base: u64, from: u64, pitch: u64,
    rows: u64, stalled: Label) -> Result<(), String>
{
    if pitch == from { return Ok(()); }
    let fragments = (pitch - from) / 32;
    arena(a, 2, arena_map.zero)?;
    for offset in (0..256).step_by(8) { a.store(Width::Dword, 31, 2, offset)?; }
    arena(a, 22, arena_map.descriptor)?;
    for offset in (0..256).step_by(8) { a.store(Width::Dword, 31, 22, offset)?; }
    a.store(Width::Dword, 2, 22, 0x10)?;
    guest(a, 1, base + from)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    let limits: [(u64, u64, u64); 3] = [(1, 32, 32), (fragments, 32, 32), (rows, 0, pitch)];
    for (axis, (limit, source, target)) in limits.into_iter().enumerate() {
        let axis = axis as u32;
        a.mov_imm64(1, limit)?;
        a.store(Width::Half, 1, 22, 0x20 + 2 * axis)?;
        a.store(Width::Half, 1, 22, 0x50 + 2 * axis)?;
        a.mov_imm64(1, source)?;
        a.store(Width::Word, 1, 22, 0x30 + 4 * axis)?;
        a.mov_imm64(1, target)?;
        a.store(Width::Word, 1, 22, 0x60 + 4 * axis)?;
    }
    a.mov_imm64(1, 1)?;
    for axis in 3..8_u32 {
        a.store(Width::Half, 1, 22, 0x20 + 2 * axis)?;
        a.store(Width::Half, 1, 22, 0x50 + 2 * axis)?;
    }
    clean(a, 22, 256)?;
    clean(a, 2, 256)?;
    let blank = TucOperand::Immediate(EMPTY_SLOT);
    let commands = [(TucCommand::dma_w([0, 1, 2, 3])?, [TucOperand::Register(22), blank, blank, blank]),
        (TucCommand::wait(false, 1, 0), [TucOperand::Immediate(0); 4])];
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))
}

/// Residual and RMSNorm over the block, GROUP rows at a time:
/// `out = bf16(h + bf16(p + b_o))` to the output rows, then the normalized
/// rows to the workspace. Row0 holds b_o, row1 γ.
fn residual_norm(a: &mut RngdAssembler, entry: Label, map: &Arena, ws: &Workspace, plan: &MoePlan)
    -> Result<(), String>
{
    let h = plan.hidden;
    let (next, done) = (a.label(), a.label());
    a.store(Width::Dword, 31, 31, L_J)?;
    a.bind(next)?;
    a.load(Width::Dword, 21, 31, L_J)?;
    a.load(Width::Dword, 2, 31, L_TB)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(22, 2, 21)?;
    a.mov_imm64(3, GROUP)?;
    a.cmp_reg64(22, 3)?;
    a.csel64(22, 22, 3, Condition::Cc)?; // X22 = rows of the group
    // Stage P rows and hidden rows.
    match plan.shard.filter(|_| plan.query_split) {
        None => {
            arena(a, 1, map.buf0)?;
            scale(a, 2, 21, 4 * h)?;
            a.mov_imm64(3, ws.projected)?;
            a.add_reg64(2, 2, 3)?;
            a.add_reg64(2, 2, 20)?;
            scale(a, 3, 22, 4 * h)?;
            copy(a, entry, 1, 2, 3)?;
        }
        Some(shard) => partial_sum(a, entry, map, ws, plan, &shard)?,
    }
    arena(a, 1, map.buf1)?;
    a.load(Width::Dword, 2, 31, L_T0)?;
    a.add_reg64(2, 2, 21)?;
    scale(a, 2, 2, 2 * h)?;
    port(a, 3, 1)?;
    a.add_reg64(2, 2, 3)?;
    scale(a, 3, 22, 2 * h)?;
    copy(a, entry, 1, 2, 3)?;
    vector_constants(a)?;
    // Residual rows into buf2.
    a.mov_imm64(23, 0)?;
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_reg64(23, 22)?;
    a.b_cond(Condition::Cs, rows_done)?;
    arena(a, 1, map.buf0)?;
    scale(a, 5, 23, 4 * h)?;
    a.add_reg64(1, 1, 5)?;
    arena(a, 2, map.row0)?;
    arena(a, 3, map.buf1)?;
    scale(a, 5, 23, 2 * h)?;
    a.add_reg64(3, 3, 5)?;
    arena(a, 4, map.buf2)?;
    a.add_reg64(4, 4, 5)?;
    a.mov_imm64(6, h / 8)?;
    let lanes = a.label();
    a.bind(lanes)?;
    ldp_q_post(a, 0, 1, 1);
    ldr_q_post(a, 2, 2, 16);
    widen(a, 4, 5, 2);
    a.emit_word(three(0x4e20_d400, 0, 0, 4)); // fadd p + b
    a.emit_word(three(0x4e20_d400, 1, 1, 5));
    round_bf16(a, 0, 6);
    round_bf16(a, 1, 7);
    ldr_q_post(a, 2, 3, 16);
    widen(a, 4, 5, 2);
    a.emit_word(three(0x4e20_d400, 0, 4, 0)); // fadd h + o
    a.emit_word(three(0x4e20_d400, 1, 5, 1));
    narrow(a, 0, 1, 6, 7);
    str_q_post(a, 6, 4, 16);
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, lanes)?;
    a.add_imm64(23, 23, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    // Output rows.
    a.load(Width::Dword, 1, 31, L_T0)?;
    a.add_reg64(1, 1, 21)?;
    scale(a, 1, 1, 2 * h)?;
    a.load(Width::Dword, 2, 31, L_OUTPUT)?;
    a.add_reg64(1, 1, 2)?;
    arena(a, 2, map.buf2)?;
    scale(a, 3, 22, 2 * h)?;
    copy(a, entry, 1, 2, 3)?;
    // RMSNorm rows into buf1.
    a.mov_imm64(23, 0)?;
    let (norm_row, norm_done) = (a.label(), a.label());
    a.bind(norm_row)?;
    a.cmp_reg64(23, 22)?;
    a.b_cond(Condition::Cs, norm_done)?;
    arena(a, 1, map.buf2)?;
    scale(a, 5, 23, 2 * h)?;
    a.add_reg64(1, 1, 5)?;
    square_sum(a, h)?;
    a.mov_imm64(5, u64::from((h as f32).to_bits()))?;
    a.fmov_s_from_w(1, 5)?;
    a.fdiv_s(0, 0, 1)?;
    a.load(Width::Dword, 5, 31, L_EPS)?;
    a.fmov_s_from_w(1, 5)?;
    a.fadd_s(0, 0, 1)?;
    a.fsqrt_s(0, 0)?;
    a.mov_imm64(5, u64::from(1.0_f32.to_bits()))?;
    a.fmov_s_from_w(1, 5)?;
    a.fdiv_s(0, 1, 0)?;
    a.fmov_w_from_s(5, 0)?;
    splat_register(a, INVERSE, 5);
    arena(a, 1, map.buf2)?;
    scale(a, 5, 23, 2 * h)?;
    a.add_reg64(1, 1, 5)?;
    arena(a, 2, map.row1)?;
    arena(a, 3, map.buf1)?;
    a.add_reg64(3, 3, 5)?;
    a.mov_imm64(6, h / 8)?;
    let lanes = a.label();
    a.bind(lanes)?;
    ldr_q_post(a, 2, 1, 16);
    widen(a, 0, 1, 2);
    a.emit_word(three(0x6e20_dc00, 0, 0, INVERSE)); // x · inv
    a.emit_word(three(0x6e20_dc00, 1, 1, INVERSE));
    ldr_q_post(a, 2, 2, 16);
    widen(a, 4, 5, 2);
    a.emit_word(three(0x6e20_dc00, 0, 0, 4)); // · γ
    a.emit_word(three(0x6e20_dc00, 1, 1, 5));
    narrow(a, 0, 1, 6, 7);
    str_q_post(a, 6, 3, 16);
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, lanes)?;
    a.add_imm64(23, 23, 1)?;
    a.b(norm_row)?;
    a.bind(norm_done)?;
    scale(a, 1, 21, 2 * h)?;
    a.mov_imm64(2, ws.normalized)?;
    a.add_reg64(1, 1, 2)?;
    a.add_reg64(1, 1, 20)?;
    arena(a, 2, map.buf1)?;
    scale(a, 3, 22, 2 * h)?;
    copy(a, entry, 1, 2, 3)?;
    a.add_reg64(21, 21, 22)?;
    a.store(Width::Dword, 21, 31, L_J)?;
    a.b(next)?;
    a.bind(done)
}

/// The O product rows of the group (X21 first row, X22 rows) into buf0 as
/// the chips' FP32 partial rows added in chip order: chip 0's partial,
/// then each further chip's added lane by lane. This chip's partial sits in
/// the workspace; a peer's arrived in its region of the current exchange.
/// Uses X1..X7, X10..X12, X24..X26.
fn partial_sum(a: &mut RngdAssembler, entry: Label, map: &Arena, ws: &Workspace, plan: &MoePlan,
    shard: &Shard) -> Result<(), String>
{
    use crate::descriptor::{PLACEMENT_CHIP, PLACEMENT_SHARED};
    let h = plan.hidden;
    guest(a, 26, shard.words + PLACEMENT_CHIP)?;
    a.load(Width::Dword, 26, 26, 0)?;
    for chip in 0..shard.chips {
        let (peer, staged) = (a.label(), a.label());
        // X2 = the chip's partial row X21 of the block.
        scale(a, 2, 21, 4 * h)?;
        a.cmp_imm64(26, chip as u16)?;
        a.b_cond(Condition::Ne, peer)?;
        a.mov_imm64(3, ws.projected)?;
        a.add_reg64(2, 2, 3)?;
        a.add_reg64(2, 2, 20)?;
        a.b(staged)?;
        a.bind(peer)?;
        a.mov_imm64(25, chip)?;
        exchange_slot(a, 3, 25, shard.chips, shard.region_bytes(plan))?;
        a.add_reg64(2, 2, 3)?;
        guest(a, 1, shard.words + PLACEMENT_SHARED)?;
        a.load(Width::Dword, 1, 1, 0)?;
        a.add_reg64(2, 2, 1)?;
        a.mov_imm64(3, shard.area)?;
        a.add_reg64(2, 2, 3)?;
        a.bind(staged)?;
        arena(a, 1, if chip == 0 { map.buf0 } else { map.buf4 })?;
        scale(a, 3, 22, 4 * h)?;
        copy(a, entry, 1, 2, 3)?;
        if chip == 0 { continue; }
        // buf0 += buf4 over the group's rows.
        arena(a, 1, map.buf0)?;
        arena(a, 2, map.buf4)?;
        scale(a, 6, 22, h / 4)?;
        let lanes = a.label();
        a.bind(lanes)?;
        ldr_q(a, 0, 1);
        ldr_q_post(a, 1, 2, 16);
        a.emit_word(three(0x4e20_d400, 0, 0, 1)); // fadd v0.4s, v0.4s, v1.4s
        str_q_post(a, 0, 1, 16);
        a.sub_imm64(6, 6, 1)?;
        a.cmp_imm64(6, 0)?;
        a.b_cond(Condition::Ne, lanes)?;
    }
    Ok(())
}

/// X{dst} = bf16_round(s{src}) as FP32 bits in s{src}. Uses X5..X7.
pub(crate) fn round_scalar(a: &mut RngdAssembler, src: u8) -> Result<(), String> {
    a.fmov_w_from_s(5, src)?;
    a.lsr_imm64(6, 5, 16)?;
    a.mov_imm64(7, 1)?;
    a.and_reg64(6, 6, 7)?;
    a.add_reg64(5, 5, 6)?;
    a.mov_imm64(7, 0x7fff)?;
    a.add_reg64(5, 5, 7)?;
    a.mov_imm64(7, 0xffff_0000)?;
    a.and_reg64(5, 5, 7)?;
    a.fmov_s_from_w(src, 5)
}

/// Router scores, top-k and weights of every token in the block. Per token:
/// `s = bf16(r + b)`, keys of the `total_cmp` order, `active` passes of a
/// strict maximum (ties keep the lower expert), weights through [`exp8`].
/// A token with a non-finite score takes zero routes. Fills routes,
/// route counts and the per-expert counts.
fn route(a: &mut RngdAssembler, entry: Label, map: &Arena, ws: &Workspace, e: u64, act: u64)
    -> Result<(), String>
{
    arena(a, 1, map.counts)?;
    for index in 0..e { a.store(Width::Dword, 31, 1, (8 * index) as u32)?; }
    let (next, done) = (a.label(), a.label());
    a.store(Width::Dword, 31, 31, L_TOKEN)?;
    a.bind(next)?;
    a.load(Width::Dword, 21, 31, L_TOKEN)?;
    a.load(Width::Dword, 2, 31, L_TB)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    arena(a, 1, map.scores)?;
    scale(a, 2, 21, 4 * e)?;
    a.mov_imm64(3, ws.scores)?;
    a.add_reg64(2, 2, 3)?;
    a.add_reg64(2, 2, 20)?;
    a.mov_imm64(3, 4 * e)?;
    copy(a, entry, 1, 2, 3)?;
    // Scores, keys and the finite flag (X24).
    arena(a, 1, map.scores)?;
    arena(a, 2, map.router_bias)?;
    arena(a, 3, map.keys)?;
    a.mov_imm64(24, 1)?;
    a.mov_imm64(4, e)?;
    let (score, scored) = (a.label(), a.label());
    a.bind(score)?;
    a.load_fp32(0, 1, 0)?;
    a.load(Width::Half, 5, 2, 0)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(1, 5)?;
    a.fadd_s(0, 0, 1)?;
    round_scalar(a, 0)?;
    a.store_fp32(0, 1, 0)?;
    // X5 = bits: exponent field all ones → infinite or NaN.
    a.mov_imm64(6, 0x7f80_0000)?;
    a.and_reg64(7, 5, 6)?;
    a.cmp_reg64(7, 6)?;
    a.csel64(24, 24, 31, Condition::Ne)?;
    // Key: positive → bits | 0x80000000; negative → !bits (32 bits).
    let (negative, keyed) = (a.label(), a.label());
    a.mov_imm64(6, 0x8000_0000)?;
    a.and_reg64(7, 5, 6)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Ne, negative)?;
    a.orr_reg64(5, 5, 6)?;
    a.b(keyed)?;
    a.bind(negative)?;
    a.mov_imm64(6, 0xffff_ffff)?;
    a.eor_reg64(5, 5, 6)?;
    a.bind(keyed)?;
    a.store(Width::Dword, 5, 3, 0)?;
    a.add_imm64(1, 1, 4)?;
    a.add_imm64(2, 2, 2)?;
    a.add_imm64(3, 3, 8)?;
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, score)?;
    a.bind(scored)?;
    // Route count of the token.
    arena(a, 1, map.route_count)?;
    a.lsl_imm64(2, 21, 3)?;
    a.add_reg64(1, 1, 2)?;
    let (routed, token_done) = (a.label(), a.label());
    a.cmp_imm64(24, 0)?;
    a.b_cond(Condition::Ne, routed)?;
    a.store(Width::Dword, 31, 1, 0)?;
    a.b(token_done)?;
    a.bind(routed)?;
    a.mov_imm64(2, act)?;
    a.store(Width::Dword, 2, 1, 0)?;
    // Selection: route k in X22, its expert at routes[(t·A + k)·8].
    a.mov_imm64(22, 0)?;
    let (pick, picked) = (a.label(), a.label());
    a.bind(pick)?;
    a.cmp_imm64(22, act as u16)?;
    a.b_cond(Condition::Cs, picked)?;
    arena(a, 3, map.keys)?;
    a.mov_imm64(4, 0)?; // expert
    a.mov_imm64(6, 0)?; // best key
    a.mov_imm64(7, 0)?; // best expert
    let (scan, scanned) = (a.label(), a.label());
    a.bind(scan)?;
    a.cmp_imm64(4, e as u16)?;
    a.b_cond(Condition::Cs, scanned)?;
    a.load(Width::Dword, 5, 3, 0)?;
    a.cmp_reg64(5, 6)?;
    a.csel64(6, 5, 6, Condition::Hi)?;
    a.csel64(7, 4, 7, Condition::Hi)?;
    a.add_imm64(3, 3, 8)?;
    a.add_imm64(4, 4, 1)?;
    a.b(scan)?;
    a.bind(scanned)?;
    // Exclude the expert, record the route, count the expert.
    arena(a, 3, map.keys)?;
    a.lsl_imm64(5, 7, 3)?;
    a.add_reg64(3, 3, 5)?;
    a.store(Width::Dword, 31, 3, 0)?;
    arena(a, 3, map.routes)?;
    scale(a, 5, 21, 8 * act)?;
    a.add_reg64(3, 3, 5)?;
    a.lsl_imm64(5, 22, 3)?;
    a.add_reg64(3, 3, 5)?;
    a.store(Width::Word, 7, 3, 0)?;
    arena(a, 3, map.counts)?;
    a.lsl_imm64(5, 7, 3)?;
    a.add_reg64(3, 3, 5)?;
    a.load(Width::Dword, 5, 3, 0)?;
    a.add_imm64(5, 5, 1)?;
    a.store(Width::Dword, 5, 3, 0)?;
    a.add_imm64(22, 22, 1)?;
    a.b(pick)?;
    a.bind(picked)?;
    // Weights: peak = max over the selected scores; v2/v3 lanes hold s − peak.
    arena(a, 3, map.routes)?;
    scale(a, 5, 21, 8 * act)?;
    a.add_reg64(23, 3, 5)?; // X23 = routes of the token
    a.mov_imm64(5, u64::from(f32::NEG_INFINITY.to_bits()))?;
    a.fmov_s_from_w(16, 5)?; // s16 = peak
    for k in 0..act {
        selected_score(a, map, 1, k)?;
        a.fmax_s(16, 16, 1)?;
    }
    vector_constants(a)?;
    a.emit_word(0x6f00_e402); // movi v2.2d, #0
    a.emit_word(0x6f00_e403); // movi v3.2d, #0
    for k in 0..act {
        selected_score(a, map, 1, k)?;
        a.fsub_s(1, 1, 16)?;
        a.fmov_w_from_s(5, 1)?;
        let (register, lane) = (2 + (k / 4) as u32, (k % 4) as u32);
        a.emit_word(0x4e00_1c00 | (((lane << 3) | 4) << 16) | (5 << 5) | register); // ins
    }
    exp8(a, &ELEMENTWISE_EXP, [2, 3]);
    // total = Σ w in rank order from 0.0; w /= total; weight = bf16(w).
    a.emit_word(0x2f00_e400); // movi d0, #0
    for k in 0..act {
        let (register, lane) = (2 + (k / 4) as u32, (k % 4) as u32);
        a.emit_word(0x0e04_3c05 | ((((lane << 3) | 4) & 0x1f) << 16) | (register << 5)); // umov w5
        a.fmov_s_from_w(1, 5)?;
        a.fadd_s(0, 0, 1)?;
    }
    for k in 0..act {
        let (register, lane) = (2 + (k / 4) as u32, (k % 4) as u32);
        a.emit_word(0x0e04_3c05 | ((((lane << 3) | 4) & 0x1f) << 16) | (register << 5));
        a.fmov_s_from_w(1, 5)?;
        a.fdiv_s(1, 1, 0)?;
        round_scalar(a, 1)?;
        a.fmov_w_from_s(5, 1)?;
        a.store(Width::Word, 5, 23, (8 * k + 4) as u32)?;
    }
    a.bind(token_done)?;
    a.add_imm64(21, 21, 1)?;
    a.store(Width::Dword, 21, 31, L_TOKEN)?;
    a.b(next)?;
    a.bind(done)
}

/// s{dst} = score of route `k` of the token whose routes start at X23.
/// Uses X5, X6.
fn selected_score(a: &mut RngdAssembler, map: &Arena, dst: u8, k: u64) -> Result<(), String> {
    a.load(Width::Word, 5, 23, (8 * k) as u32)?;
    a.lsl_imm64(5, 5, 2)?;
    arena(a, 6, map.scores)?;
    a.add_reg64(6, 6, 5)?;
    a.load_fp32(dst, 6, 0)
}

/// Per-expert offsets and the entries `t·A + k` of every route, grouped by
/// expert in token order.
fn dispatch_lists(a: &mut RngdAssembler, map: &Arena, e: u64, act: u64) -> Result<(), String> {
    arena(a, 1, map.counts)?;
    arena(a, 2, map.offsets)?;
    arena(a, 3, map.cursor)?;
    a.mov_imm64(4, 0)?;
    a.mov_imm64(6, e)?;
    let prefix = a.label();
    a.bind(prefix)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.store(Width::Dword, 4, 3, 0)?;
    a.load(Width::Dword, 5, 1, 0)?;
    a.add_reg64(4, 4, 5)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.add_imm64(3, 3, 8)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, prefix)?;
    // Entries.
    a.mov_imm64(21, 0)?;
    let (token, tokens_done) = (a.label(), a.label());
    a.bind(token)?;
    a.load(Width::Dword, 2, 31, L_TB)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, tokens_done)?;
    arena(a, 1, map.route_count)?;
    a.lsl_imm64(2, 21, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 24, 1, 0)?;
    a.mov_imm64(22, 0)?;
    let (rank, ranks_done) = (a.label(), a.label());
    a.bind(rank)?;
    a.cmp_reg64(22, 24)?;
    a.b_cond(Condition::Cs, ranks_done)?;
    scale(a, 4, 21, act)?;
    a.add_reg64(4, 4, 22)?; // entry
    arena(a, 1, map.routes)?;
    a.lsl_imm64(2, 4, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Word, 5, 1, 0)?; // expert
    arena(a, 1, map.cursor)?;
    a.lsl_imm64(2, 5, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 6, 1, 0)?;
    a.add_imm64(7, 6, 1)?;
    a.store(Width::Dword, 7, 1, 0)?;
    arena(a, 1, map.entries)?;
    a.lsl_imm64(2, 6, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 4, 1, 0)?;
    a.add_imm64(22, 22, 1)?;
    a.b(rank)?;
    a.bind(ranks_done)?;
    a.add_imm64(21, 21, 1)?;
    a.b(token)?;
    a.bind(tokens_done)
}

/// X{dst} = entry `j` of the current expert (X{j}). Uses X1, X2.
fn entry_at(a: &mut RngdAssembler, map: &Arena, dst: u8, j: u8) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, L_FIRST)?;
    a.add_reg64(1, 1, j)?;
    a.lsl_imm64(1, 1, 3)?;
    arena(a, 2, map.entries)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, dst, 1, 0)
}

/// Stage `count` bias elements of operand `index` from element X{first}
/// into the arena at `offset`, then keep every `pitch`-th element.
fn stage_bias(a: &mut RngdAssembler, entry: Label, offset: u64, index: u32, first: u8,
    count: u64) -> Result<(), String>
{
    port(a, 2, index)?;
    a.load(Width::Dword, 4, 31, L_PITCH)?;
    a.mul_reg64(3, first, 4)?;
    a.lsl_imm64(3, 3, 1)?;
    a.add_reg64(2, 2, 3)?;
    scale(a, 3, 4, 2 * count)?;
    arena(a, 1, offset)?;
    copy(a, entry, 1, 2, 3)?;
    // In place: row[u] = row[u · pitch].
    arena(a, 1, offset)?;
    a.mov_reg64(2, 1)?;
    a.load(Width::Dword, 4, 31, L_PITCH)?;
    a.lsl_imm64(4, 4, 1)?;
    a.mov_imm64(6, count)?;
    let next = a.label();
    a.bind(next)?;
    a.load(Width::Half, 5, 2, 0)?;
    a.store(Width::Half, 5, 1, 0)?;
    a.add_imm64(1, 1, 2)?;
    a.add_reg64(2, 2, 4)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, next)
}

/// Every expert with routes: gather its rows, the up and gate projections,
/// SwiGLU, the down projection and the weighted stash rows.
fn experts(a: &mut RngdAssembler, entries: Entries, map: &Arena, ws: &Workspace, plan: &MoePlan,
    returned: Label, outside: Label) -> Result<(), String>
{
    let (h, i, act) = (plan.hidden, plan.intermediate, plan.active);
    let (kph, kpi) = (plan.padded_hidden(), plan.padded_intermediate());
    let (next, done, skip) = (a.label(), a.label(), a.label());
    a.load(Width::Dword, 21, 31, L_LO)?;
    a.store(Width::Dword, 21, 31, L_E)?;
    a.bind(next)?;
    a.load(Width::Dword, 21, 31, L_E)?;
    a.load(Width::Dword, 2, 31, L_HI)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    arena(a, 1, map.counts)?;
    a.lsl_imm64(2, 21, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 3, 1, 0)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, skip)?;
    a.store(Width::Dword, 3, 31, L_COUNT)?;
    arena(a, 1, map.offsets)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 3, 1, 0)?;
    a.store(Width::Dword, 3, 31, L_FIRST)?;
    // Gather the expert's normalized rows into rows of KpH columns.
    a.mov_imm64(22, 0)?;
    let (gather, gathered) = (a.label(), a.label());
    a.bind(gather)?;
    a.load(Width::Dword, 3, 31, L_COUNT)?;
    a.cmp_reg64(22, 3)?;
    a.b_cond(Condition::Cs, gathered)?;
    entry_at(a, map, 4, 22)?;
    a.mov_imm64(5, act)?;
    a.udiv_reg64(4, 4, 5)?; // token
    scale(a, 2, 4, 2 * h)?;
    a.mov_imm64(5, ws.normalized)?;
    a.add_reg64(2, 2, 5)?;
    a.add_reg64(2, 2, 20)?;
    scale(a, 1, 22, 2 * kph)?;
    a.mov_imm64(5, ws.gathered)?;
    a.add_reg64(1, 1, 5)?;
    a.add_reg64(1, 1, 20)?;
    a.mov_imm64(3, 2 * h)?;
    copy(a, entries.copy, 1, 2, 3)?;
    a.add_imm64(22, 22, 1)?;
    a.b(gather)?;
    a.bind(gathered)?;
    // Up and gate: planes from physical row e·I·pitch of this chip's planes.
    for (codes, scales, target) in [(7_u32, 8_u32, ws.up), (10, 11, ws.gate)] {
        local_expert(a, 1)?;
        scale(a, 1, 1, i)?;
        a.load(Width::Dword, 2, 31, L_PITCH)?;
        a.mul_reg64(1, 1, 2)?; // physical row
        scale(a, 3, 1, h / 2)?;
        a.load(Width::Dword, 4, 31, PORTS + 8 * codes)?;
        a.add_reg64(3, 3, 4)?;
        scale(a, 5, 1, h / 32)?;
        a.load(Width::Dword, 4, 31, PORTS + 8 * scales)?;
        a.add_reg64(5, 5, 4)?;
        a.load(Width::Dword, 6, 31, L_PITCH)?;
        dequantize_call(a, entries.dequantize, returned, outside, [Arg::Reg(3), Arg::Reg(5),
            Arg::Const(i), Arg::Const(h), Arg::Reg(6), Arg::Const(ws.dequantized), Arg::Const(kph)])?;
        a.load(Width::Dword, 3, 31, L_COUNT)?;
        matrix_call(a, entries.matrix, returned, [Arg::Const(ws.gathered),
            Arg::Const(ws.dequantized), Arg::Const(target), Arg::Reg(3), Arg::Const(i),
            Arg::Const(kph)])?;
    }
    // SwiGLU rows into the activated matrix (rows of KpI columns).
    local_expert(a, 21)?;
    scale(a, 21, 21, i)?;
    stage_bias(a, entries.copy, map.row0, 9, 21, i)?;
    local_expert(a, 21)?;
    scale(a, 21, 21, i)?;
    stage_bias(a, entries.copy, map.row1, 12, 21, i)?;
    swiglu_rows(a, entries.copy, map, ws, i, kpi)?;
    // Down: planes from row e·H.
    local_expert(a, 1)?;
    scale(a, 1, 1, h)?;
    scale(a, 3, 1, i / 2)?;
    a.load(Width::Dword, 4, 31, PORTS + 8 * 13)?;
    a.add_reg64(3, 3, 4)?;
    scale(a, 5, 1, i / 32)?;
    a.load(Width::Dword, 4, 31, PORTS + 8 * 14)?;
    a.add_reg64(5, 5, 4)?;
    dequantize_call(a, entries.dequantize, returned, outside, [Arg::Reg(3), Arg::Reg(5),
        Arg::Const(h), Arg::Const(i), Arg::Const(1), Arg::Const(ws.dequantized), Arg::Const(kpi)])?;
    a.load(Width::Dword, 3, 31, L_COUNT)?;
    matrix_call(a, entries.matrix, returned, [Arg::Const(ws.activated), Arg::Const(ws.dequantized),
        Arg::Const(ws.down), Arg::Reg(3), Arg::Const(h), Arg::Const(kpi)])?;
    // Weighted stash rows.
    arena(a, 1, map.row0)?;
    port(a, 2, 15)?;
    local_expert(a, 3)?;
    scale(a, 3, 3, 2 * h)?;
    a.add_reg64(2, 2, 3)?;
    a.mov_imm64(3, 2 * h)?;
    copy(a, entries.copy, 1, 2, 3)?;
    stash_rows(a, entries.copy, map, ws, h)?;
    a.bind(skip)?;
    a.load(Width::Dword, 21, 31, L_E)?;
    a.add_imm64(21, 21, 1)?;
    a.store(Width::Dword, 21, 31, L_E)?;
    a.b(next)?;
    a.bind(done)
}

/// X{dst} = the current expert's index among this chip's experts. Uses X9.
fn local_expert(a: &mut RngdAssembler, dst: u8) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, L_E)?;
    a.load(Width::Dword, 9, 31, L_LO)?;
    a.sub_reg64(dst, dst, 9)
}

/// `blr` through the PE runtime callback pointer at `CALLBACK_PAGE + slot`.
/// Uses X9, X10 and the AAPCS64 caller-saved state.
fn runtime_call(a: &mut RngdAssembler, slot: u32) -> Result<(), String> {
    a.mov_imm64(9, CALLBACK_PAGE)?;
    a.load(Width::Dword, 10, 9, slot)?;
    a.emit_word(0xd63f_0000 | (10 << 5)); // blr x10
    Ok(())
}

/// Copy X2 bytes from local X0 to peer-window X1 and yield until the
/// transfer completes.
fn peer_copy(a: &mut RngdAssembler) -> Result<(), String> {
    a.dsb_sy();
    runtime_call(a, PEER_DMA_SLOT)?;
    a.mov_imm64(9, 0xff)?;
    a.and_reg64(0, 0, 9)?;
    a.mov_imm64(9, 0x300)?;
    a.orr_reg64(0, 0, 9)?;
    a.mov_imm64(1, 0)?;
    a.mov_imm64(2, 0)?;
    runtime_call(a, YIELD_SLOT)
}

/// X{dst} = `(parity · chips + chip) · unit` of the current exchange for
/// chip X{chip}. Uses X9.
fn exchange_slot(a: &mut RngdAssembler, dst: u8, chip: u8, chips: u64, unit: u64)
    -> Result<(), String>
{
    a.load(Width::Dword, dst, 31, L_EXCHANGE)?;
    a.mov_imm64(9, 1)?;
    a.and_reg64(dst, dst, 9)?;
    a.mov_imm64(9, chips)?;
    a.mul_reg64(dst, dst, 9)?;
    a.add_reg64(dst, dst, chip)?;
    a.mov_imm64(9, unit)?;
    a.mul_reg64(dst, dst, 9)
}

/// Send this chip's rows of the block (`row_bytes` a token from guest
/// `source`) and its token to every peer, then wait for every peer's token
/// ([`Shard`]).
fn exchange(a: &mut RngdAssembler, plan: &MoePlan, shard: &Shard, stalled: Label, source: u64,
    row_bytes: u64) -> Result<(), String>
{
    use crate::descriptor::{PLACEMENT_CHIP, PLACEMENT_OUTBOX, PLACEMENT_SEQUENCE, PLACEMENT_SHARED};
    let region = shard.region_bytes(plan);
    let flags = shard.flags_offset(plan);
    // X21 placement words, X26 this chip.
    guest(a, 21, shard.words)?;
    a.load(Width::Dword, 26, 21, PLACEMENT_CHIP as u32)?;
    a.load(Width::Dword, 1, 21, PLACEMENT_SEQUENCE as u32)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 21, PLACEMENT_SEQUENCE as u32)?;
    a.mov_imm64(2, 0xffff_ffff)?;
    a.and_reg64(1, 1, 2)?;
    a.mov_imm64(2, u64::from(shard.tag) << 32)?;
    a.orr_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, L_EXCHANGE)?;
    a.store(Width::Dword, 1, 21, PLACEMENT_OUTBOX as u32)?;
    for word in 1..8_u32 {
        a.store(Width::Dword, 31, 21, PLACEMENT_OUTBOX as u32 + 8 * word)?;
    }
    a.add_imm64(1, 21, PLACEMENT_OUTBOX as u16)?;
    a.dc_civac(1)?;
    a.dsb_sy();
    for peer in 0..shard.chips {
        let skip = a.label();
        a.cmp_imm64(26, peer as u16)?;
        a.b_cond(Condition::Eq, skip)?;
        // X22 = the peer's exchange area through its window.
        a.load(Width::Dword, 22, 21, PLACEMENT_SHARED as u32)?;
        a.mov_imm64(9, shard.window(peer)?.wrapping_add(shard.area))?;
        a.add_reg64(22, 22, 9)?;
        // Stash rows of the block into this chip's region.
        exchange_slot(a, 1, 26, shard.chips, region)?;
        a.add_reg64(1, 22, 1)?;
        guest(a, 0, source)?;
        a.load(Width::Dword, 2, 31, L_TB)?;
        scale(a, 2, 2, row_bytes)?;
        peer_copy(a)?;
        // The token into this chip's flag.
        exchange_slot(a, 1, 26, shard.chips, 64)?;
        a.add_reg64(1, 22, 1)?;
        a.mov_imm64(9, flags)?;
        a.add_reg64(1, 1, 9)?;
        a.add_imm64(0, 21, PLACEMENT_OUTBOX as u16)?;
        a.mov_imm64(2, 64)?;
        peer_copy(a)?;
        a.bind(skip)?;
    }
    a.load(Width::Dword, 25, 31, L_EXCHANGE)?;
    for peer in 0..shard.chips {
        let (skip, poll, arrived) = (a.label(), a.label(), a.label());
        a.cmp_imm64(26, peer as u16)?;
        a.b_cond(Condition::Eq, skip)?;
        // X24 = this chip's flag of the peer.
        a.mov_imm64(1, peer)?;
        exchange_slot(a, 24, 1, shard.chips, 64)?;
        a.load(Width::Dword, 1, 21, PLACEMENT_SHARED as u32)?;
        a.add_reg64(24, 24, 1)?;
        a.mov_imm64(9, shard.area + flags)?;
        a.add_reg64(24, 24, 9)?;
        a.mov_imm64(23, FLAG_POLLS)?;
        a.bind(poll)?;
        a.dc_civac(24)?;
        a.dsb_sy();
        a.load(Width::Dword, 1, 24, 0)?;
        a.cmp_reg64(1, 25)?;
        a.b_cond(Condition::Eq, arrived)?;
        a.sub_imm64(23, 23, 1)?;
        a.cmp_imm64(23, 0)?;
        a.b_cond(Condition::Ne, poll)?;
        a.b(stalled)?;
        a.bind(arrived)?;
        a.store(Width::Dword, 31, 24, 0)?;
        a.dc_civac(24)?;
        a.dsb_sy();
        a.bind(skip)?;
    }
    Ok(())
}

/// Rows j of the current expert, GROUP at a time: U and G rows in, the
/// SwiGLU row out to row j of the activated matrix.
fn swiglu_rows(a: &mut RngdAssembler, entry: Label, map: &Arena, ws: &Workspace, i: u64, kpi: u64)
    -> Result<(), String>
{
    let (next, done) = (a.label(), a.label());
    a.mov_imm64(21, 0)?;
    a.bind(next)?;
    a.load(Width::Dword, 2, 31, L_COUNT)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(22, 2, 21)?;
    a.mov_imm64(3, GROUP)?;
    a.cmp_reg64(22, 3)?;
    a.csel64(22, 22, 3, Condition::Cc)?;
    for (offset, source) in [(map.buf0, ws.up), (map.buf3, ws.gate)] {
        arena(a, 1, offset)?;
        scale(a, 2, 21, 4 * i)?;
        a.mov_imm64(3, source)?;
        a.add_reg64(2, 2, 3)?;
        a.add_reg64(2, 2, 20)?;
        scale(a, 3, 22, 4 * i)?;
        copy(a, entry, 1, 2, 3)?;
    }
    vector_constants(a)?;
    a.load(Width::Dword, 5, 31, L_LIMIT)?;
    splat_register(a, LIMIT, 5);
    a.emit_word(three(0x6ea0_f800, NEG_LIMIT, LIMIT, 0)); // fneg
    a.load(Width::Dword, 5, 31, L_ALPHA)?;
    splat_register(a, NEG_ALPHA, 5);
    a.emit_word(three(0x6ea0_f800, NEG_ALPHA, NEG_ALPHA, 0));
    a.mov_imm64(23, 0)?;
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_reg64(23, 22)?;
    a.b_cond(Condition::Cs, rows_done)?;
    arena(a, 1, map.buf0)?;
    scale(a, 5, 23, 4 * i)?;
    a.add_reg64(1, 1, 5)?; // U
    arena(a, 2, map.buf3)?;
    a.add_reg64(2, 2, 5)?; // G
    arena(a, 3, map.row0)?; // up bias
    arena(a, 4, map.row1)?; // gate bias
    arena(a, 6, map.buf1)?;
    a.mov_imm64(7, i / 8)?;
    let lanes = a.label();
    a.bind(lanes)?;
    // value = bf16(U + b_u) in v16/v18; gated = bf16(G + b_g) in v0/v1.
    ldp_q_post(a, 0, 1, 1);
    ldr_q_post(a, 2, 3, 16);
    widen(a, 4, 5, 2);
    a.emit_word(three(0x4e20_d400, 16, 0, 4));
    a.emit_word(three(0x4e20_d400, 18, 1, 5));
    round_bf16(a, 16, 6);
    round_bf16(a, 18, 6);
    ldp_q_post(a, 0, 1, 2);
    ldr_q_post(a, 2, 4, 16);
    widen(a, 4, 5, 2);
    a.emit_word(three(0x4e20_d400, 0, 0, 4));
    a.emit_word(three(0x4e20_d400, 1, 1, 5));
    round_bf16(a, 0, 6);
    round_bf16(a, 1, 6);
    // g = minNum(gated, L); v = min(max(value, −L), L).
    a.emit_word(three(0x4ea0_c400, 0, 0, LIMIT)); // fminnm
    a.emit_word(three(0x4ea0_c400, 1, 1, LIMIT));
    a.emit_word(three(0x4e20_f400, 16, 16, NEG_LIMIT)); // fmax
    a.emit_word(three(0x4e20_f400, 18, 18, NEG_LIMIT));
    a.emit_word(three(0x4ea0_f400, 16, 16, LIMIT)); // fmin
    a.emit_word(three(0x4ea0_f400, 18, 18, LIMIT));
    // x = −α·g; e = exp(x); g / (1 + e) · (v + 1).
    a.emit_word(three(0x6e20_dc00, 2, NEG_ALPHA, 0));
    a.emit_word(three(0x6e20_dc00, 3, NEG_ALPHA, 1));
    exp8(a, &ELEMENTWISE_EXP, [2, 3]);
    a.emit_word(three(0x4e20_d400, 2, ONE, 2)); // 1 + e
    a.emit_word(three(0x4e20_d400, 3, ONE, 3));
    a.emit_word(three(0x6e20_fc00, 0, 0, 2)); // g / (1 + e)
    a.emit_word(three(0x6e20_fc00, 1, 1, 3));
    a.emit_word(three(0x4e20_d400, 16, 16, ONE)); // v + 1
    a.emit_word(three(0x4e20_d400, 18, 18, ONE));
    a.emit_word(three(0x6e20_dc00, 0, 0, 16));
    a.emit_word(three(0x6e20_dc00, 1, 1, 18));
    narrow(a, 0, 1, 6, 7);
    str_q_post(a, 6, 6, 16);
    a.sub_imm64(7, 7, 1)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Ne, lanes)?;
    // Row out: activated row j + q.
    a.add_reg64(1, 21, 23)?;
    scale(a, 1, 1, 2 * kpi)?;
    a.mov_imm64(2, ws.activated)?;
    a.add_reg64(1, 1, 2)?;
    a.add_reg64(1, 1, 20)?;
    arena(a, 2, map.buf1)?;
    a.mov_imm64(3, 2 * i)?;
    copy(a, entry, 1, 2, 3)?;
    a.add_imm64(23, 23, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    a.add_reg64(21, 21, 22)?;
    a.b(next)?;
    a.bind(done)
}

/// Rows j of the current expert: `bf16(bf16(d + b_d) · w)` to stash row
/// `t·A + k` of entry j. Row0 holds b_d.
fn stash_rows(a: &mut RngdAssembler, entry: Label, map: &Arena, ws: &Workspace, h: u64)
    -> Result<(), String>
{
    let (next, done) = (a.label(), a.label());
    a.mov_imm64(21, 0)?;
    a.bind(next)?;
    a.load(Width::Dword, 2, 31, L_COUNT)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(22, 2, 21)?;
    a.mov_imm64(3, GROUP)?;
    a.cmp_reg64(22, 3)?;
    a.csel64(22, 22, 3, Condition::Cc)?;
    arena(a, 1, map.buf0)?;
    scale(a, 2, 21, 4 * h)?;
    a.mov_imm64(3, ws.down)?;
    a.add_reg64(2, 2, 3)?;
    a.add_reg64(2, 2, 20)?;
    scale(a, 3, 22, 4 * h)?;
    copy(a, entry, 1, 2, 3)?;
    vector_constants(a)?;
    a.mov_imm64(23, 0)?;
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_reg64(23, 22)?;
    a.b_cond(Condition::Cs, rows_done)?;
    a.add_reg64(24, 21, 23)?;
    entry_at(a, map, 24, 24)?; // X24 = entry
    arena(a, 1, map.routes)?;
    a.lsl_imm64(2, 24, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Word, 5, 1, 4)?;
    splat_register(a, WEIGHT, 5);
    arena(a, 1, map.buf0)?;
    scale(a, 5, 23, 4 * h)?;
    a.add_reg64(1, 1, 5)?;
    arena(a, 2, map.row0)?;
    arena(a, 3, map.buf1)?;
    a.mov_imm64(6, h / 8)?;
    let lanes = a.label();
    a.bind(lanes)?;
    ldp_q_post(a, 0, 1, 1);
    ldr_q_post(a, 2, 2, 16);
    widen(a, 4, 5, 2);
    a.emit_word(three(0x4e20_d400, 0, 0, 4));
    a.emit_word(three(0x4e20_d400, 1, 1, 5));
    round_bf16(a, 0, 6);
    round_bf16(a, 1, 6);
    a.emit_word(three(0x6e20_dc00, 0, 0, WEIGHT));
    a.emit_word(three(0x6e20_dc00, 1, 1, WEIGHT));
    narrow(a, 0, 1, 6, 7);
    str_q_post(a, 6, 3, 16);
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, lanes)?;
    scale(a, 1, 24, 2 * h)?;
    a.mov_imm64(2, ws.stash)?;
    a.add_reg64(1, 1, 2)?;
    a.add_reg64(1, 1, 20)?;
    arena(a, 2, map.buf1)?;
    a.mov_imm64(3, 2 * h)?;
    copy(a, entry, 1, 2, 3)?;
    a.add_imm64(23, 23, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    a.add_reg64(21, 21, 22)?;
    a.b(next)?;
    a.bind(done)
}

/// Every token of the block: `out = bf16(out + bf16(Σ_k stash_k))`, ranks
/// added in order from 0.0. Under a [`Shard`] each rank row comes from the
/// chip that holds its expert: this chip's stash or that chip's region.
fn combine(a: &mut RngdAssembler, entry: Label, map: &Arena, ws: &Workspace, plan: &MoePlan)
    -> Result<(), String>
{
    let (h, act) = (plan.hidden, plan.active);
    let (next, done) = (a.label(), a.label());
    a.mov_imm64(21, 0)?;
    a.bind(next)?;
    a.load(Width::Dword, 2, 31, L_TB)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    arena(a, 1, map.route_count)?;
    a.lsl_imm64(2, 21, 3)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 22, 1, 0)?; // routes of the token
    let staged = a.label();
    a.cmp_imm64(22, 0)?;
    a.b_cond(Condition::Eq, staged)?;
    match plan.shard {
        None => {
            arena(a, 1, map.buf0)?;
            scale(a, 2, 21, 2 * h * act)?;
            a.mov_imm64(3, ws.stash)?;
            a.add_reg64(2, 2, 3)?;
            a.add_reg64(2, 2, 20)?;
            scale(a, 3, 22, 2 * h)?;
            copy(a, entry, 1, 2, 3)?;
        }
        Some(shard) => {
            use crate::descriptor::{PLACEMENT_CHIP, PLACEMENT_SHARED};
            // X24 rank, X25 entry t·A + k, X26 owner chip of its expert.
            let (rank, own, staged_rank) = (a.label(), a.label(), a.label());
            a.mov_imm64(24, 0)?;
            a.bind(rank)?;
            a.cmp_reg64(24, 22)?;
            a.b_cond(Condition::Cs, staged)?;
            scale(a, 25, 21, act)?;
            a.add_reg64(25, 25, 24)?;
            arena(a, 1, map.routes)?;
            a.lsl_imm64(2, 25, 3)?;
            a.add_reg64(1, 1, 2)?;
            a.load(Width::Word, 26, 1, 0)?;
            a.mov_imm64(9, shard.slice)?;
            a.udiv_reg64(26, 26, 9)?;
            // Source row: this chip's stash, or the owner's region here.
            scale(a, 2, 25, 2 * h)?;
            guest(a, 1, shard.words + PLACEMENT_CHIP)?;
            a.load(Width::Dword, 1, 1, 0)?;
            a.cmp_reg64(1, 26)?;
            a.b_cond(Condition::Eq, own)?;
            exchange_slot(a, 3, 26, shard.chips, shard.region_bytes(plan))?;
            a.add_reg64(2, 2, 3)?;
            guest(a, 1, shard.words + PLACEMENT_SHARED)?;
            a.load(Width::Dword, 1, 1, 0)?;
            a.add_reg64(2, 2, 1)?;
            a.mov_imm64(3, shard.area)?;
            a.add_reg64(2, 2, 3)?;
            a.b(staged_rank)?;
            a.bind(own)?;
            a.mov_imm64(3, ws.stash)?;
            a.add_reg64(2, 2, 3)?;
            a.add_reg64(2, 2, 20)?;
            a.bind(staged_rank)?;
            arena(a, 1, map.buf0)?;
            scale(a, 3, 24, 2 * h)?;
            a.add_reg64(1, 1, 3)?;
            a.mov_imm64(3, 2 * h)?;
            copy(a, entry, 1, 2, 3)?;
            a.add_imm64(24, 24, 1)?;
            a.b(rank)?;
        }
    }
    a.bind(staged)?;
    // Output row t0 + t.
    a.load(Width::Dword, 23, 31, L_T0)?;
    a.add_reg64(23, 23, 21)?;
    scale(a, 23, 23, 2 * h)?;
    a.load(Width::Dword, 2, 31, L_OUTPUT)?;
    a.add_reg64(23, 23, 2)?;
    arena(a, 1, map.buf2)?;
    a.mov_imm64(3, 2 * h)?;
    copy(a, entry, 1, 23, 3)?;
    vector_constants(a)?;
    arena(a, 1, map.buf0)?; // stash column pointer
    arena(a, 3, map.buf2)?;
    a.mov_imm64(6, h / 8)?;
    a.mov_imm64(7, 2 * h)?;
    let lanes = a.label();
    a.bind(lanes)?;
    a.emit_word(0x6f00_e400); // movi v0.2d, #0
    a.emit_word(0x6f00_e401); // movi v1.2d, #0
    a.mov_reg64(4, 1)?;
    a.mov_reg64(5, 22)?;
    let (rank, ranks_done) = (a.label(), a.label());
    a.bind(rank)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, ranks_done)?;
    ldr_q(a, 2, 4);
    widen(a, 16, 18, 2);
    a.emit_word(three(0x4e20_d400, 0, 0, 16));
    a.emit_word(three(0x4e20_d400, 1, 1, 18));
    a.add_reg64(4, 4, 7)?;
    a.sub_imm64(5, 5, 1)?;
    a.b(rank)?;
    a.bind(ranks_done)?;
    round_bf16(a, 0, 6);
    round_bf16(a, 1, 6);
    ldr_q(a, 2, 3);
    widen(a, 16, 18, 2);
    a.emit_word(three(0x4e20_d400, 0, 16, 0));
    a.emit_word(three(0x4e20_d400, 1, 18, 1));
    narrow(a, 0, 1, 6, 7);
    str_q_post(a, 6, 3, 16);
    a.add_imm64(1, 1, 16)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, lanes)?;
    arena(a, 2, map.buf2)?;
    a.mov_imm64(3, 2 * h)?;
    copy(a, entry, 23, 2, 3)?;
    a.add_imm64(21, 21, 1)?;
    a.b(next)?;
    a.bind(done)
}

// ---------------------------------------------------------------------------
// Selection by execution.

/// One generated mixture problem.
#[derive(Clone, Debug)]
pub struct MixtureCase {
    pub tokens: usize,
    pub hidden: usize,
    pub intermediate: usize,
    pub query_heads: usize,
    pub head_width: usize,
    pub experts: usize,
    pub active: usize,
    pub epsilon: f32,
    pub alpha: f32,
    pub limit: f32,
    pub pitch: usize,
    /// The sixteen operands in word order, as bytes.
    pub operands: Vec<Vec<u8>>,
}

fn bf16_row(generator: &mut Generator, count: usize, scale: f32) -> Vec<u8> {
    (0..count).flat_map(|_| bf16_bits(generator.unit() * scale).to_le_bytes()).collect()
}

impl MixtureCase {
    pub fn generate(seed: u64, tokens: usize, hidden: usize, intermediate: usize, experts: usize,
        active: usize, pitch: usize) -> Self
    {
        let mut g = Generator::new(seed);
        let (query_heads, head_width) = (2, hidden / 2);
        let qw = query_heads * head_width;
        let codes = |g: &mut Generator, rows: usize, columns: usize| -> Vec<u8> {
            (0..rows * columns / 2).map(|_| g.below(256) as u8).collect()
        };
        let exponents = |g: &mut Generator, rows: usize, columns: usize| -> Vec<u8> {
            (0..rows * columns / 32).map(|_| 118 + g.below(10) as u8).collect()
        };
        let planes = experts * intermediate * pitch;
        let operands = vec![
            bf16_row(&mut g, tokens * qw, 1.0),
            bf16_row(&mut g, tokens * hidden, 1.0),
            bf16_row(&mut g, hidden * qw, 0.25),
            bf16_row(&mut g, hidden, 0.5),
            bf16_row(&mut g, hidden, 1.5),
            bf16_row(&mut g, experts * hidden, 0.5),
            bf16_row(&mut g, experts, 0.5),
            codes(&mut g, planes, hidden),
            exponents(&mut g, planes, hidden),
            bf16_row(&mut g, planes, 0.5),
            codes(&mut g, planes, hidden),
            exponents(&mut g, planes, hidden),
            bf16_row(&mut g, planes, 0.5),
            codes(&mut g, experts * hidden, intermediate),
            exponents(&mut g, experts * hidden, intermediate),
            bf16_row(&mut g, experts * hidden, 0.5),
        ];
        Self { tokens, hidden, intermediate, query_heads, head_width, experts, active,
            epsilon: 1e-5, alpha: 1.702, limit: 7.0, pitch, operands }
    }

    /// The `Mixture` record bytes under `layout`.
    pub fn shape(&self, layout: &ShapeLayout) -> Vec<u8> {
        let values: [u64; 12] = [self.tokens as u64, self.hidden as u64, self.intermediate as u64,
            self.query_heads as u64, 1, self.head_width as u64, self.experts as u64,
            self.active as u64, u64::from(self.epsilon.to_bits()), u64::from(self.alpha.to_bits()),
            u64::from(self.limit.to_bits()), self.pitch as u64];
        let mut bytes = vec![0_u8; 128];
        for (index, value) in values.into_iter().enumerate() {
            let at = layout.0[index] as usize;
            if FLOAT_FIELDS.contains(&index) {
                bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
            } else {
                bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
        }
        bytes
    }
}

fn bf16_at(bytes: &[u8], index: usize) -> f32 {
    bf16_value(u16::from_le_bytes([bytes[2 * index], bytes[2 * index + 1]]))
}

fn exp(value: f32) -> f32 {
    wasm_direct_core::math::elementary::exponential(f64::from(value))
}

/// The source `mixture` over one case: BF16 output rows [T, H].
pub fn reference(case: &MixtureCase) -> Vec<u16> {
    let (t, hd, id, e, act, pitch) = (case.tokens, case.hidden, case.intermediate, case.experts,
        case.active, case.pitch);
    let qw = case.query_heads * case.head_width;
    let op = &case.operands;
    let table = native_mxfp4::source_table().unwrap_or_default();
    let table = |exponent: u8, code: u8| -> f32 {
        let at = 4 * (usize::from(exponent) * 16 + usize::from(code));
        f32::from_le_bytes([table[at], table[at + 1], table[at + 2], table[at + 3]])
    };
    let project = |input: &[f32], codes: &[u8], scales: &[u8], first: usize, rows: usize,
        columns: usize, pitch: usize| -> Vec<f32> {
        (0..rows).map(|row| {
            let physical = first + row * pitch;
            let mut sum = 0.0_f32;
            for column in 0..columns {
                let byte = codes[physical * columns / 2 + column / 2];
                let code = if column % 2 == 0 { byte & 15 } else { byte >> 4 };
                sum += table(scales[physical * columns / 32 + column / 32], code) * input[column];
            }
            sum
        }).collect()
    };
    let mut output = vec![0.0_f32; t * hd];
    for token in 0..t {
        for c in 0..hd {
            let mut sum = 0.0_f32;
            for k in 0..qw { sum += bf16_at(&op[2], c * qw + k) * bf16_at(&op[0], token * qw + k); }
            let biased = bf16_round(sum + bf16_at(&op[3], c));
            output[token * hd + c] = bf16_round(bf16_at(&op[1], token * hd + c) + biased);
        }
    }
    for token in 0..t {
        let row = &output[token * hd..(token + 1) * hd];
        let mut squares = 0.0_f32;
        for &x in row { squares += x * x; }
        let inverse = 1.0 / (squares / hd as f32 + case.epsilon).sqrt();
        let normalized: Vec<f32> = (0..hd).map(|c| bf16_round(row[c] * inverse * bf16_at(&op[4], c)))
            .collect();
        let scores: Vec<f32> = (0..e).map(|x| {
            let mut sum = 0.0_f32;
            for c in 0..hd { sum += bf16_at(&op[5], x * hd + c) * normalized[c]; }
            bf16_round(sum + bf16_at(&op[6], x))
        }).collect();
        let mut total = vec![0.0_f32; hd];
        if scores.iter().all(|score| score.is_finite()) {
            let mut chosen: Vec<usize> = Vec::new();
            for _ in 0..act {
                let mut best: Option<usize> = None;
                for (index, score) in scores.iter().enumerate() {
                    if chosen.contains(&index) { continue; }
                    if best.is_none_or(|current| score.total_cmp(&scores[current])
                        == core::cmp::Ordering::Greater) { best = Some(index); }
                }
                chosen.extend(best);
            }
            let peak = chosen.iter().fold(f32::NEG_INFINITY, |best, &x| best.max(scores[x]));
            let mut weights: Vec<f32> = chosen.iter().map(|&x| exp(scores[x] - peak)).collect();
            let sum = weights.iter().fold(0.0_f32, |acc, w| acc + w);
            for weight in &mut weights { *weight /= sum; }
            for (&expert, &weight) in chosen.iter().zip(&weights) {
                let weight = bf16_round(weight);
                let first = expert * id * pitch;
                let up = project(&normalized, &op[7], &op[8], first, id, hd, pitch);
                let gate = project(&normalized, &op[10], &op[11], first, id, hd, pitch);
                let activated: Vec<f32> = (0..id).map(|u| {
                    let at = first + u * pitch;
                    let value = bf16_round(up[u] + bf16_at(&op[9], at));
                    let gated = bf16_round(gate[u] + bf16_at(&op[12], at));
                    let g = gated.min(case.limit);
                    let v = value.clamp(-case.limit, case.limit);
                    bf16_round(g / (1.0 + exp(-case.alpha * g)) * (v + 1.0))
                }).collect();
                let down = project(&activated, &op[13], &op[14], expert * hd, hd, id, 1);
                for c in 0..hd {
                    let value = bf16_round(down[c] + bf16_at(&op[15], expert * hd + c));
                    total[c] += bf16_round(value * weight);
                }
            }
        }
        for c in 0..hd {
            output[token * hd + c] = bf16_round(output[token * hd + c] + bf16_round(total[c]));
        }
    }
    output.into_iter().map(bf16_bits).collect()
}

/// Field offsets from the closure's three-integer reader record: called as
/// `(record, words, first)` it writes the twelve word values from `first`.
fn reader_layout(probe: &mut Probe, record: u32) -> Option<ShapeLayout> {
    const FIRST: u64 = 20;
    let words: Vec<u8> = (0..64_u64).flat_map(|index| (0x5a00 + index).to_le_bytes()).collect();
    let words = probe.place(&words).ok()?;
    let record_bytes = probe.place(&[0_u8; 256]).ok()?;
    probe.call(record, &[record_bytes, words, FIRST])?;
    let bytes = probe.read(record_bytes, 256).ok()?;
    let mut offsets = [0_u32; 12];
    for (index, offset) in offsets.iter_mut().enumerate() {
        let value = 0x5a00 + FIRST + index as u64;
        let found = if FLOAT_FIELDS.contains(&index) {
            (0..253).step_by(4).find(|&at| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2],
                bytes[at + 3]]) == value as u32)
        } else {
            (0..249).step_by(8).find(|&at| u64::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2],
                bytes[at + 3], bytes[at + 4], bytes[at + 5], bytes[at + 6], bytes[at + 7]]) == value)
        }?;
        *offset = found as u32;
    }
    let mut sorted = offsets.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    (sorted.len() == 12).then_some(ShapeLayout(offsets))
}

/// Run `record` as `mixture(words, output, workspace, shape)` on `case`.
pub fn run_mixture(probe: &mut Probe, record: u32, case: &MixtureCase, layout: &ShapeLayout)
    -> Option<Vec<u16>>
{
    let mut words = vec![0_u8; 64 * 8];
    for (index, operand) in case.operands.iter().enumerate() {
        let address = probe.place(operand).ok()?;
        words[8 * index..8 * index + 8].copy_from_slice(&address.to_le_bytes());
    }
    let words = probe.place(&words).ok()?;
    let output = probe.place(&vec![0_u8; 2 * case.tokens * case.hidden]).ok()?;
    let workspace = probe.place(&vec![0_u8; 16384 + 64 * case.tokens * case.hidden
        + 64 * (case.intermediate + case.hidden + case.experts)]).ok()?;
    let shape = probe.place(&case.shape(layout)).ok()?;
    probe.call(record, &[words, output, workspace, shape])?;
    let bytes = probe.read(output, 2 * case.tokens * case.hidden).ok()?;
    Some(bytes.chunks_exact(2).map(|pair| u16::from_le_bytes([pair[0], pair[1]])).collect())
}

/// The selection case: three tokens, H = I = 64, eight experts, two active,
/// up/gate pitch 2; the record's BF16 output rows equal [`reference`].
fn mixture_case(probe: &mut Probe, record: u32, layout: &ShapeLayout) -> Option<bool> {
    let case = MixtureCase::generate(0x6d6f_6500 + u64::from(record), 3, 64, 64, 8, 2, 2);
    Some(run_mixture(probe, record, &case, layout)? == reference(&case))
}

/// Leaf lowering of the closure's mixture record. A stage's optional `moe`
/// object names `hidden`, `intermediate`, `query_width`, `experts`,
/// `active`, `tokens` (rows of one dispatch block) and `pes`; the defaults
/// carry GPT-OSS-120B over the four-PE group.
#[derive(Clone, Debug, Default)]
pub struct MixtureLeaves;

fn stage_plan(stage: &serde_json::Value) -> MoePlan {
    let mut plan = MoePlan::default();
    let Some(object) = stage.get("moe") else { return plan };
    let read = |key: &str| object.get(key).and_then(|value| value.as_u64());
    if let Some(value) = read("hidden") { plan.hidden = value; }
    if let Some(value) = read("intermediate") { plan.intermediate = value; }
    if let Some(value) = read("query_width") { plan.query_width = value; }
    if let Some(value) = read("experts") { plan.experts = value; }
    if let Some(value) = read("active") { plan.active = value; }
    if let Some(value) = read("tokens") { plan.tokens = value; }
    if let Some(value) = read("pes") { plan.pes = value as usize; }
    plan
}

/// The mixture records of a closure with the record layout their reader
/// writes. A candidate takes four integers, reaches the exponential, the
/// square root and FP32 products, and calls an `mxfp4_project` record
/// ([`native_mxfp4::find_projects`]); the generated case rejects a record
/// whose output differs from [`reference`]. The interpreter reads every
/// linked address row through `polytime_core::portable::decode::decode_linked`,
/// so the case runs the record whole, `Mxfp4::decode_block` included; a case
/// the interpreter stops keeps the record selected by its call structure.
pub fn find_mixtures(image: &polytime::RuntimeImage, polyasm: &[u8], closure: &[u32])
    -> Vec<(u32, ShapeLayout)>
{
    let projects = native_mxfp4::find_projects(image, polyasm, closure);
    if projects.is_empty() { return Vec::new(); }
    let shared = std::sync::Arc::new(polyasm.to_vec());
    let mut layout = None;
    for &record in closure {
        let Some(found) = signature(image, record) else { continue };
        if found.integers != 3 || found.floats != 0 || found.returns != 0 { continue; }
        let (sender, receiver) = std::sync::mpsc::channel();
        if run_case(&shared, CASE_LIMIT, move |probe| {
            let found = reader_layout(probe, record);
            let _ = sender.send(found);
            Some(found.is_some())
        }) {
            layout = receiver.recv().ok().flatten();
            if layout.is_some() { break; }
        }
    }
    let Some(layout) = layout else { return Vec::new() };
    let program = image.program();
    let mut found = Vec::new();
    for &record in closure {
        let Some(shape) = signature(image, record) else { continue };
        if shape.integers != 4 || shape.floats != 0 || shape.returns != 0 { continue; }
        let opcodes = reached_opcodes(image, record);
        if !(opcodes.contains(&Opcode::Fexp32) && opcodes.contains(&Opcode::Fsqrt32)
            && opcodes.contains(&Opcode::Fmul32)) { continue; }
        let Some(function) = program.function_by_record(record) else { continue };
        let calls_project = (0..function.count).any(|index| program
            .callee(polyasm_format::ir::Site { record, index })
            .is_some_and(|callee| projects.contains(&callee)));
        if !calls_project { continue; }
        let (sender, receiver) = std::sync::mpsc::channel();
        let ran = run_case(&shared, CASE_LIMIT, move |probe| {
            let verdict = mixture_case(probe, record, &layout);
            let _ = sender.send(verdict);
            Some(true)
        });
        let verdict = if ran { receiver.recv().ok().flatten() } else { None };
        if verdict != Some(false) { found.push((record, layout)); }
    }
    found
}

impl LeafLowering for MixtureLeaves {
    fn name(&self) -> &str { "MoE dispatch" }

    fn stage_key(&self) -> Option<&str> { Some("moe") }

    fn exchange_bytes(&self, stage: &serde_json::Value, chips: u32) -> Result<u64, String> {
        let plan = stage_plan(stage);
        let shard = Shard { chips: u64::from(chips), slice: plan.experts.div_ceil(u64::from(chips)),
            words: 0, area: 0, tag: 1 };
        Ok(if chips > 1 { shard.exchange_bytes(&plan) } else { 0 })
    }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        let mut plan = stage_plan(context.stage);
        plan.shard = context.placement.map(|placement| {
            let chips = u64::from(placement.chips);
            Shard { chips, slice: plan.experts.div_ceil(chips), words: placement.words,
                area: placement.area, tag: placement.tag }
        });
        // weighted_v (operand 0) split along its columns splits the output
        // projection's contraction over the chips.
        plan.query_split = plan.shard.is_some() && context.stage.get("chip_split")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|pairs| pairs.iter().any(|pair| pair == &serde_json::json!([0, 1])));
        let mut bodies = Vec::new();
        let mut workspace_bytes = 0;
        for (record, layout) in find_mixtures(context.image, context.polyasm_bytes, context.closure) {
            let task = emit_mixture(&plan, &layout, context.workspace_offset)?;
            workspace_bytes = plan.workspace_bytes()?;
            bodies.push(LeafBody { record, task, native_stack_bytes: plan.stack_bytes() });
        }
        Ok(LeafLowered { bodies, workspace_bytes })
    }
}
