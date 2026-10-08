//! Expert mixture of the GPT-OSS stages: the source `mixture` record
//! (output projection, residual, post-attention RMSNorm, router, top-k
//! selection with softmax over the selected scores, MXFP4 SwiGLU experts,
//! weighted combination, residual) as one device body with expert dispatch.
//!
//! The source runs the experts token by token. The body runs them expert by
//! expert over a block of tokens: every token row an expert receives joins
//! one gathered matrix, and each of the expert's three MXFP4 planes meets all
//! its rows in the embedded fused GEMV ([`native_mxfp4::emit_gemv`]: the
//! vector units dequantize the plane into slice SRAM and the grouped GEMV
//! Main streams it against each row). Blocks outside the GEMV form (more
//! rows than [`native_mxfp4::GEMV_MAX_ROWS`]) dequantize the plane once
//! through [`native_mxfp4::emit_dequantize`] into a workspace matrix that
//! the embedded [`native_matmul`] body multiplies with all rows. Each
//! (token, rank) result row keeps the source rounding `bf16(bf16(d + b) · w)`
//! in a stash, and the combination adds a token's stash rows in rank order
//! from 0.0, as the source's `total` does, so the dispatch order leaves the
//! values unchanged.
//!
//! The core passes run on the lead PE's Advanced SIMD unit over SCM row
//! groups that the embedded [`crate::compiler::native_copy`] routine stages:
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

use crate::compiler::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width},
    native_core::{self, ELEMENTWISE_EXP, exp8, three, widen},
    native_matmul::{
        self, MatmulArguments, MatmulPlan, MatrixOutput, Placement,
    },
    native_mxfp4,
    native_probe::{
        CASE_LIMIT, Generator, Probe, bf16_bits, bf16_round, bf16_value,
        reached_opcodes, run_case, signature,
    },
};
pub(crate) use crate::consts::compiler::native_moe::MASK;
pub use crate::consts::compiler::native_moe::PHASE_NAMES;
use crate::consts::compiler::native_moe::{
    CALLBACK_PAGE, DQ, EMPTY_SLOT, F_ACTIVE, F_ALPHA, F_EPSILON, F_EXPERTS,
    F_HEAD_WIDTH, F_HIDDEN, F_INTERMEDIATE, F_LIMIT, F_PITCH, F_QUERY_HEADS,
    F_TOKENS, FLAG_POLLS, FLOAT_FIELDS, GO_EXPERTS, GO_SOLO, GROUP, GV,
    INVERSE, L_ALPHA, L_ARENA, L_CALL, L_COUNT, L_E, L_EPS, L_EXCHANGE,
    L_FIRST, L_HI, L_J, L_LIMIT, L_LO, L_OUTPUT, L_PHASE, L_PITCH, L_POSTED,
    L_RANK, L_REQUESTS, L_SHAPE, L_STATUS, L_SUMS, L_T, L_T0, L_TB, L_TOKEN,
    L_WORDS, LIMIT, LOCAL_HBM, LOCALS, MAILBOX_POLLS, MAILBOX_STATE,
    MAX_ACTIVE, MB_DONE, MB_FRAME, MB_GO, MB_LEAD, MB_WORKER, NEG_ALPHA,
    NEG_LIMIT, NORM_ROWS, ONE, PEER_DMA_SLOT, PORTS, QSAVE, READER_FIRST,
    REMOTE_WINDOWS, RF, ROUTE_EXPONENT, ROUTE_NONFINITE, ROUTE_ROWS,
    ROUTE_SIGN, STATE_END, STATE_FIRST, WEIGHT, WINDOW_SLOTS, YIELD_SLOT,
};

/// Compile-time geometry of one mixture body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MoePlan {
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
    /// Address of `{count, ticks}` pairs the body adds its phases to:
    /// [`PHASE_NAMES`] in order.
    pub phases: Option<u64>,
    /// Clusters of the chip that run experts: with 2 the chip's second
    /// cluster runs the worker body ([`emit_worker`]) and takes every other
    /// expert with rows.
    pub clusters: u64,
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
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Shard {
    pub chips: u64,
    /// Experts per chip.
    pub slice: u64,
    /// Guest offset of the placement words
    /// ([`crate::compiler::descriptor::ChipPlacement`]).
    pub words: u64,
    /// Offset of this body's exchange area in the shared block.
    pub area: u64,
    /// Nonzero tag of the exchange tokens.
    pub tag: u32,
}

impl Shard {
    fn region_bytes(&self, plan: &MoePlan) -> u64 {
        round256(plan.tokens * plan.active * plan.hidden * 2)
    }

    fn flags_offset(&self, plan: &MoePlan) -> u64 {
        2 * self.chips * self.region_bytes(plan)
    }

    /// Shared-block bytes of the exchange area.
    pub fn exchange_bytes(&self, plan: &MoePlan) -> u64 {
        round256(self.flags_offset(plan) + 2 * self.chips * 64)
    }

    /// Peer-window address of the shared block of chip `peer`, less the
    /// local HBM base: add a local shared-block address.
    fn window(&self, peer: u64) -> Result<u64, String> {
        let chips = self.chips;
        if chips < 2 || chips > WINDOW_SLOTS / 2 || peer >= chips {
            return Err(format!(
                "peer window of chip {peer} among {chips} chips"
            ));
        }
        Ok(
            ((REMOTE_WINDOWS
                + chips
                + peer * ((WINDOW_SLOTS - chips) / chips))
                << 32)
                .wrapping_sub(LOCAL_HBM),
        )
    }
}

/// Byte offsets of the `Mixture` fields in source order: tokens, hidden,
/// intermediate, query heads, KV heads, head width, experts, active,
/// epsilon, alpha, limit, pitch.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShapeLayout(pub [u32; 12]);

/// SCM arena offsets for one plan.
#[derive(Copy, Clone, Debug)]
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
    /// The held top-k of one token: `{key u32, expert u32}` rows.
    topk: u64,
    /// Bytes of buf0.
    buf0_bytes: u64,
    bytes: u64,
}

/// Linear-memory workspace offsets for one plan.
#[derive(Copy, Clone, Debug)]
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
    /// Two-cluster plans: the worker's expert areas and the mailbox.
    worker: Option<WorkerAreas>,
}

/// The worker cluster's expert matrices and the shared mailbox.
#[derive(Copy, Clone, Debug)]
struct WorkerAreas {
    gathered: u64,
    up: u64,
    gate: u64,
    activated: u64,
    down: u64,
    dequantized: u64,
    matrix: u64,
    mailbox: u64,
}
const _: () =
    assert!(MB_FRAME + (STATE_END - STATE_FIRST) as u64 <= MAILBOX_STATE);

fn round256(bytes: u64) -> u64 {
    bytes.next_multiple_of(256)
}

impl MoePlan {
    fn padded_hidden(&self) -> u64 {
        native_mxfp4::padded_columns(self.hidden)
    }

    fn padded_intermediate(&self) -> u64 {
        native_mxfp4::padded_columns(self.intermediate)
    }

    fn check(&self) -> Result<(), String> {
        let ok = self.hidden % 64 == 0
            && self.intermediate % 64 == 0
            && self.query_width % 8 == 0
            && self.experts > 0
            && self.experts % 4 == 0
            && self.experts <= 1024
            && (1..=MAX_ACTIVE).contains(&self.active)
            && self.active <= self.experts
            && self.tokens > 0
            && self.tokens <= 1024
            && (1..=4).contains(&self.pes)
            && self.hidden <= 0xffff
            && self.intermediate <= 0xffff
            && (1..=2).contains(&self.clusters);
        let shard_ok = self.shard.is_none_or(|shard| shard.chips >= 2 && shard.slice > 0
            && shard.slice * shard.chips >= self.experts && shard.tag != 0
            && shard.words % 256 == 0 && shard.area % 256 == 0)
            // An FP32 partial row fits the region of a stash row block.
            && (!self.query_split || (self.shard.is_some() && self.active >= 2));
        if ok && shard_ok {
            Ok(())
        } else {
            Err(format!("mixture geometry {self:?} outside the device form"))
        }
    }

    fn widths(&self) -> Vec<u64> {
        let mut widths = vec![
            self.query_width,
            self.hidden,
            self.padded_hidden(),
            self.padded_intermediate(),
        ];
        widths.sort_unstable();
        widths.dedup();
        widths
    }

    fn matmul_plan(&self) -> MatmulPlan {
        MatmulPlan {
            placement: Placement {
                fused_pes: self.pes as u8,
            },
            ..MatmulPlan::default()
        }
    }

    fn arena(&self) -> Arena {
        let wide = self.hidden.max(self.intermediate);
        let mut at = 0;
        let mut take = |bytes: u64| {
            let start = at;
            at = round256(at + bytes);
            start
        };
        let buf0 = take((GROUP * wide * 4).max(self.active * self.hidden * 2));
        let buf1 = take(GROUP * wide * 2);
        let buf2 = take(GROUP * wide * 2);
        // buf3 also holds NORM_ROWS normalized BF16 rows (2·GROUP·wide ≥
        // NORM_ROWS·H).
        let buf3 = take(GROUP * wide * 4);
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
        let topk = take(8 * MAX_ACTIVE);
        let buf0_bytes = buf1 - buf0;
        Arena {
            buf0,
            buf1,
            buf2,
            buf3,
            buf4,
            row0,
            row1,
            router_bias,
            scores,
            keys,
            routes,
            route_count,
            counts,
            offsets,
            cursor,
            entries,
            zero,
            descriptor,
            topk,
            buf0_bytes,
            bytes: at,
        }
    }

    fn workspace(&self, base: u64) -> Result<Workspace, String> {
        let (t, h, i) = (self.tokens, self.hidden, self.intermediate);
        let mut at = base;
        let mut take = |bytes: u64| {
            let start = at;
            at = round256(at + bytes);
            start
        };
        let projected = take(4 * t * h);
        let normalized = take(2 * t * h);
        let scores = take(4 * t * self.experts);
        let gathered = take(2 * t * self.padded_hidden());
        let up = take(4 * t * i);
        let gate = take(4 * t * i);
        let activated = take(2 * t * self.padded_intermediate());
        let down = take(4 * t * h);
        let stash = take(2 * t * self.active * h);
        let dequantized = take(
            2 * h.max(i) * self.padded_hidden().max(self.padded_intermediate()),
        );
        let matrix = take(native_matmul::workspace_bytes_planned(
            &self.widths(),
            MatrixOutput::F32,
            self.matmul_plan(),
        )?);
        let mut lead = Workspace {
            projected,
            normalized,
            scores,
            gathered,
            up,
            gate,
            activated,
            down,
            stash,
            dequantized,
            matrix,
            bytes: 0,
            worker: None,
        };
        if self.clusters == 2 {
            // The worker's expert matrices beside the lead's, then the mailbox.
            let mut worker = lead;
            worker.gathered = take(2 * t * self.padded_hidden());
            worker.up = take(4 * t * i);
            worker.gate = take(4 * t * i);
            worker.activated = take(2 * t * self.padded_intermediate());
            worker.down = take(4 * t * h);
            worker.dequantized = take(
                2 * h.max(i)
                    * self.padded_hidden().max(self.padded_intermediate()),
            );
            worker.matrix = take(native_matmul::workspace_bytes_planned(
                &self.widths(),
                MatrixOutput::F32,
                self.matmul_plan(),
            )?);
            let mailbox = take(
                MAILBOX_STATE + (self.arena_span().1 - self.arena_span().0),
            );
            lead.worker = Some(WorkerAreas {
                gathered: worker.gathered,
                up: worker.up,
                gate: worker.gate,
                activated: worker.activated,
                down: worker.down,
                dequantized: worker.dequantized,
                matrix: worker.matrix,
                mailbox,
            });
        }
        lead.bytes = at - base;
        Ok(lead)
    }

    /// The worker's view of the workspace: its expert matrices, the lead's
    /// normalized rows and stash.
    fn worker_workspace(&self, base: u64) -> Result<(Workspace, u64), String> {
        let lead = self.workspace(base)?;
        let areas = lead
            .worker
            .ok_or("mixture worker workspace of a one-cluster plan")?;
        Ok((
            Workspace {
                gathered: areas.gathered,
                up: areas.up,
                gate: areas.gate,
                activated: areas.activated,
                down: areas.down,
                dequantized: areas.dequantized,
                matrix: areas.matrix,
                ..lead
            },
            areas.mailbox,
        ))
    }

    /// Arena span the lead publishes to the worker: routes through entries.
    fn arena_span(&self) -> (u64, u64) {
        let map = self.arena();
        (map.routes, map.entries + 8 * self.tokens * self.active)
    }

    /// Linear-memory bytes of the body's workspace.
    pub fn workspace_bytes(&self) -> Result<u64, String> {
        Ok(self.workspace(0)?.bytes)
    }

    /// Guest offset of a two-cluster plan's mailbox done word for a body at
    /// guest `workspace`.
    pub(crate) fn mailbox_done(
        &self,
        workspace: u64,
    ) -> Result<Option<u64>, String> {
        Ok(self
            .workspace(workspace)?
            .worker
            .map(|areas| areas.mailbox + MB_DONE))
    }

    fn frame(&self) -> u32 {
        (LOCALS + 256 + self.arena().bytes as u32).next_multiple_of(16)
    }

    /// Native stack of the body and its embedded callables.
    pub fn stack_bytes(&self) -> usize {
        self.frame() as usize
            + native_matmul::STACK_BYTES
                .max(native_mxfp4::DEQUANTIZE_STACK_BYTES)
                .max(native_mxfp4::GEMV_STACK_BYTES)
                .max(crate::compiler::native_copy::STACK_BYTES)
            + 64
    }
}

pub(crate) fn splat(
    a: &mut RngdAssembler,
    vector: u8,
    scratch: u8,
    bits: u32,
) -> Result<(), String> {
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
    a.emit_word(
        0x3cc0_0400
            | ((bytes & 0x1ff) << 12)
            | (u32::from(n) << 5)
            | u32::from(t),
    );
}

pub(crate) fn str_q_post(a: &mut RngdAssembler, t: u8, n: u8, bytes: u32) {
    a.emit_word(
        0x3c80_0400
            | ((bytes & 0x1ff) << 12)
            | (u32::from(n) << 5)
            | u32::from(t),
    );
}

pub(crate) fn ldp_q_post(a: &mut RngdAssembler, t1: u8, t2: u8, n: u8) {
    a.emit_word(
        0xacc1_0000
            | (u32::from(t2) << 10)
            | (u32::from(n) << 5)
            | u32::from(t1),
    );
}

pub(crate) fn ldr_q(a: &mut RngdAssembler, t: u8, n: u8) {
    a.emit_word(0x3dc0_0000 | (u32::from(n) << 5) | u32::from(t));
}

/// `vD.8h = bf16(vLo : vHi)` through [`native_core::narrow8`].
pub(crate) fn narrow(
    a: &mut RngdAssembler,
    lo: u8,
    hi: u8,
    dst: u8,
    scratch: u8,
) {
    native_core::narrow8(a, lo, hi, dst, scratch);
}

/// X{dst} = arena + offset. Uses X10 for large offsets.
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

/// X{dst} = X20 + guest constant `offset`.
pub(crate) fn guest(
    a: &mut RngdAssembler,
    dst: u8,
    offset: u64,
) -> Result<(), String> {
    a.mov_imm64(dst, offset)?;
    a.add_reg64(dst, dst, 20)
}

/// X{dst} = X20 + port `index` (guest offset of operand word `index`).
fn port(a: &mut RngdAssembler, dst: u8, index: u32) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, PORTS + 8 * index)?;
    a.add_reg64(dst, dst, 20)
}

/// X{dst} = X{src} · constant. Uses X10.
fn scale(
    a: &mut RngdAssembler,
    dst: u8,
    src: u8,
    factor: u64,
) -> Result<(), String> {
    a.mov_imm64(10, factor)?;
    a.mul_reg64(dst, src, 10)
}

/// Copy X{bytes} bytes from X{src} to X{dst} through the embedded routine.
pub(crate) fn copy(
    a: &mut RngdAssembler,
    entry: Label,
    dst: u8,
    src: u8,
    bytes: u8,
) -> Result<(), String> {
    a.mov_reg64(11, bytes)?;
    a.mov_reg64(10, src)?;
    a.mov_reg64(9, dst)?;
    native_core::call_copy(a, entry)
}

/// Device body of the source `mixture(words, output, workspace, shape)`.
/// Status X0: 0 done; 1 a record value outside the compiled geometry or
/// MXFP4 planes outside the device form; other values from the embedded
/// callables (37 a device stall).
pub(crate) fn emit_mixture(
    plan: &MoePlan,
    layout: &ShapeLayout,
    workspace: u64,
) -> Result<NativeDeviceTask, String> {
    plan.check()?;
    let arena_map = plan.arena();
    let ws = plan.workspace(workspace)?;
    let frame = plan.frame();
    let (h, i, e, act) =
        (plan.hidden, plan.intermediate, plan.experts, plan.active);
    let (kph, kpi) = (plan.padded_hidden(), plan.padded_intermediate());
    let matrix = native_matmul::emit_callable_planned(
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
        &plan.widths(),
        ws.matrix,
        &[],
        MatrixOutput::F32,
        plan.matmul_plan(),
    )?;
    let dequantize = native_mxfp4::emit_dequantize(plan.pes)?;
    let gemv = native_mxfp4::emit_gemv(plan.pes, &[h, i])?;

    let mut a = RngdAssembler::new();
    let (copy_entry, matrix_entry, dequantize_entry, gemv_entry) =
        (a.label(), a.label(), a.label(), a.label());
    let (outside, finished, stalled, returned) =
        (a.label(), a.label(), a.label(), a.label());
    a.reserve_stack(frame)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for pair in 0..4_u32 {
        // stp q8+2p, q9+2p, [sp, #QSAVE + 32p]
        let (t1, t2) = (8 + 2 * pair, 9 + 2 * pair);
        a.emit_word(
            0xad00_0000
                | (((QSAVE + 32 * pair) / 16) << 15)
                | (t2 << 10)
                | (31 << 5)
                | t1,
        );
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
    let field =
        |a: &mut RngdAssembler, dst: u8, index: usize| -> Result<(), String> {
            if FLOAT_FIELDS.contains(&index) {
                a.load(Width::Word, dst, 2, layout.0[index])
            } else {
                a.load(Width::Dword, dst, 2, layout.0[index])
            }
        };
    for (index, expected) in [
        (F_HIDDEN, h),
        (F_INTERMEDIATE, i),
        (F_EXPERTS, e),
        (F_ACTIVE, act),
    ] {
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
    for (index, local) in [
        (F_TOKENS, L_T),
        (F_EPSILON, L_EPS),
        (F_ALPHA, L_ALPHA),
        (F_LIMIT, L_LIMIT),
        (F_PITCH, L_PITCH),
    ] {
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
            guest(
                &mut a,
                1,
                shard.words + crate::compiler::descriptor::PLACEMENT_CHIP,
            )?;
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

    if let Some(WorkerAreas { mailbox, .. }) = ws.worker {
        // This call's count; the worker counts its own calls alike.
        a.store(Width::Dword, 31, 31, L_POSTED)?;
        guest(&mut a, 1, mailbox + MB_LEAD)?;
        a.load(Width::Dword, 2, 1, 0)?;
        a.add_imm64(2, 2, 1)?;
        a.store(Width::Dword, 2, 1, 0)?;
        a.store(Width::Dword, 2, 31, L_CALL)?;
        a.dc_civac(1)?;
        a.dsb_sy();
    }
    phase_start(&mut a, plan)?;
    // Zero columns of the gathered and activated matrices past H and I.
    zero_columns(
        &mut a,
        &arena_map,
        ws.gathered,
        2 * h,
        2 * kph,
        plan.tokens,
        stalled,
    )?;
    zero_columns(
        &mut a,
        &arena_map,
        ws.activated,
        2 * i,
        2 * kpi,
        plan.tokens,
        stalled,
    )?;
    // The router bias stays in its own arena row for the call.
    stage_row(&mut a, copy_entry, arena_map.router_bias, 6, 2 * e)?;
    phase_mark(&mut a, plan, 12)?;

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
    matrix_call(
        &mut a,
        matrix_entry,
        returned,
        [
            Arg::Reg(1),
            Arg::Port(2),
            Arg::Const(ws.projected),
            Arg::Reg(3),
            Arg::Const(h),
            Arg::Const(plan.query_width),
        ],
    )?;
    // O bias and post-attention gamma: the expert passes reuse these rows.
    stage_row(&mut a, copy_entry, arena_map.row0, 3, 2 * h)?;
    stage_row(&mut a, copy_entry, arena_map.row1, 4, 2 * h)?;
    phase_mark(&mut a, plan, 0)?;
    if let Some(shard) = plan.shard.filter(|_| plan.query_split) {
        exchange(&mut a, plan, &shard, stalled, ws.projected, 4 * h)?;
        phase_mark(&mut a, plan, 1)?;
    }
    residual_norm(&mut a, copy_entry, &arena_map, &ws, plan)?;
    phase_mark(&mut a, plan, 2)?;
    // Router scores S = N · R^T.
    a.load(Width::Dword, 3, 31, L_TB)?;
    matrix_call(
        &mut a,
        matrix_entry,
        returned,
        [
            Arg::Const(ws.normalized),
            Arg::Port(5),
            Arg::Const(ws.scores),
            Arg::Reg(3),
            Arg::Const(e),
            Arg::Const(h),
        ],
    )?;
    phase_mark(&mut a, plan, 3)?;
    route(&mut a, copy_entry, &arena_map, &ws, e, act)?;
    dispatch_lists(&mut a, &arena_map, e, act)?;
    phase_mark(&mut a, plan, 4)?;
    let entries = Entries {
        copy: copy_entry,
        matrix: matrix_entry,
        dequantize: dequantize_entry,
        gemv: gemv_entry,
    };
    match ws.worker {
        Some(WorkerAreas { mailbox, .. }) => {
            // One block a call: the worker takes every other expert with rows;
            // more blocks run every expert here.
            let (solo, joined) = (a.label(), a.label());
            a.load(Width::Dword, 1, 31, L_T0)?;
            a.cmp_imm64(1, 0)?;
            a.b_cond(Condition::Ne, solo)?;
            a.load(Width::Dword, 1, 31, L_TB)?;
            a.load(Width::Dword, 2, 31, L_T)?;
            a.cmp_reg64(1, 2)?;
            a.b_cond(Condition::Ne, solo)?;
            publish(&mut a, copy_entry, plan, mailbox)?;
            post(&mut a, mailbox, GO_EXPERTS)?;
            experts(
                &mut a,
                entries,
                &arena_map,
                &ws,
                plan,
                returned,
                outside,
                Some(0),
            )?;
            let (arrived, missing) = (a.label(), a.label());
            await_word(&mut a, mailbox + MB_DONE, 1, arrived, missing)?;
            // A worker past its polls leaves its experts here.
            a.bind(missing)?;
            experts(
                &mut a,
                entries,
                &arena_map,
                &ws,
                plan,
                returned,
                outside,
                Some(1),
            )?;
            a.bind(arrived)?;
            a.b(joined)?;
            a.bind(solo)?;
            let posted = a.label();
            a.load(Width::Dword, 1, 31, L_POSTED)?;
            a.cmp_imm64(1, 0)?;
            a.b_cond(Condition::Ne, posted)?;
            post(&mut a, mailbox, GO_SOLO)?;
            a.bind(posted)?;
            experts(
                &mut a, entries, &arena_map, &ws, plan, returned, outside, None,
            )?;
            a.bind(joined)?;
        }
        None => experts(
            &mut a, entries, &arena_map, &ws, plan, returned, outside, None,
        )?,
    }
    if let Some(shard) = plan.shard {
        exchange(&mut a, plan, &shard, stalled, ws.stash, 2 * act * h)?;
        phase_mark(&mut a, plan, 10)?;
    }
    combine(&mut a, copy_entry, &arena_map, &ws, plan)?;
    phase_mark(&mut a, plan, 11)?;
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
    if let Some(WorkerAreas { mailbox, .. }) = ws.worker {
        // A call that never posted releases the worker.
        let posted = a.label();
        a.load(Width::Dword, 1, 31, L_POSTED)?;
        a.cmp_imm64(1, 0)?;
        a.b_cond(Condition::Ne, posted)?;
        a.mov_reg64(19, 0)?;
        post(&mut a, mailbox, GO_SOLO)?;
        a.mov_reg64(0, 19)?;
        a.bind(posted)?;
    }
    for pair in 0..4_u32 {
        // ldp q8+2p, q9+2p, [sp, #QSAVE + 32p]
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
    native_mxfp4::append_callable(&mut a, dequantize_entry, &dequantize)?;
    native_mxfp4::append_callable(&mut a, gemv_entry, &gemv)?;
    native_mxfp4::append_callable(&mut a, matrix_entry, &matrix)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// Publish the frame state and the arena span the worker's experts read.
fn publish(
    a: &mut RngdAssembler,
    entry: Label,
    plan: &MoePlan,
    mailbox: u64,
) -> Result<(), String> {
    let (first, end) = plan.arena_span();
    guest(a, 1, mailbox + MB_FRAME)?;
    a.add_imm64(2, 31, STATE_FIRST as u16)?;
    a.mov_imm64(3, u64::from(STATE_END - STATE_FIRST))?;
    copy(a, entry, 1, 2, 3)?;
    guest(a, 1, mailbox + MAILBOX_STATE)?;
    arena(a, 2, first)?;
    a.mov_imm64(3, end - first)?;
    copy(a, entry, 1, 2, 3)
}

/// The lead's post `count << 8 | state`. Uses X1..X3, X9.
fn post(a: &mut RngdAssembler, mailbox: u64, state: u64) -> Result<(), String> {
    a.dsb_sy();
    a.load(Width::Dword, 2, 31, L_CALL)?;
    a.lsl_imm64(2, 2, 8)?;
    a.mov_imm64(3, state)?;
    a.orr_reg64(2, 2, 3)?;
    guest(a, 1, mailbox + MB_GO)?;
    a.store(Width::Dword, 2, 1, 0)?;
    a.dc_civac(1)?;
    a.dsb_sy();
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, L_POSTED)
}

/// Poll the mailbox word at guest `offset` until it holds
/// `L_CALL << 8 | state` (then `arrived`) or [`MAILBOX_POLLS`] pass (then
/// `missing`). Uses X1..X4.
fn await_word(
    a: &mut RngdAssembler,
    offset: u64,
    state: u64,
    arrived: Label,
    missing: Label,
) -> Result<(), String> {
    let poll = a.label();
    a.load(Width::Dword, 2, 31, L_CALL)?;
    a.lsl_imm64(2, 2, 8)?;
    a.mov_imm64(3, state)?;
    a.orr_reg64(2, 2, 3)?;
    guest(a, 1, offset)?;
    a.mov_imm64(4, MAILBOX_POLLS)?;
    a.bind(poll)?;
    a.dc_civac(1)?;
    a.dsb_sy();
    a.load(Width::Dword, 3, 1, 0)?;
    a.cmp_reg64(3, 2)?;
    a.b_cond(Condition::Eq, arrived)?;
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, poll)?;
    a.b(missing)
}

/// Body of the chip's second cluster for a two-cluster mixture: count the
/// call, wait for the lead's post of this count, and on an experts post take
/// the published frame state and arena span and run every other expert with
/// rows ([`experts`] parity 1) into its own matrices and the shared stash,
/// then post done. X20 holds the linear memory base. Status X0: 0 done, 1 a
/// geometry outside the device form, 37 a device stall or a missing post.
pub fn emit_worker(
    plan: &MoePlan,
    workspace: u64,
) -> Result<NativeDeviceTask, String> {
    plan.check()?;
    let plan = &MoePlan {
        phases: None,
        ..plan.clone()
    };
    let arena_map = plan.arena();
    let (ws, mailbox) = plan.worker_workspace(workspace)?;
    let frame = plan.frame();
    let (h, i) = (plan.hidden, plan.intermediate);
    let (kph, kpi) = (plan.padded_hidden(), plan.padded_intermediate());
    let matrix = native_matmul::emit_callable_planned(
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
        &plan.widths(),
        ws.matrix,
        &[],
        MatrixOutput::F32,
        plan.matmul_plan(),
    )?;
    let dequantize = native_mxfp4::emit_dequantize(plan.pes)?;
    let gemv = native_mxfp4::emit_gemv(plan.pes, &[h, i])?;

    let mut a = RngdAssembler::new();
    let (copy_entry, matrix_entry, dequantize_entry, gemv_entry) =
        (a.label(), a.label(), a.label(), a.label());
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
    let set_arena = |a: &mut RngdAssembler| -> Result<(), String> {
        a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
        a.align_down_256(1, 1)?;
        a.store(Width::Dword, 1, 31, L_ARENA)
    };
    set_arena(&mut a)?;
    guest(&mut a, 1, mailbox + MB_WORKER)?;
    a.load(Width::Dword, 2, 1, 0)?;
    a.add_imm64(2, 2, 1)?;
    a.store(Width::Dword, 2, 1, 0)?;
    a.store(Width::Dword, 2, 31, L_CALL)?;
    a.dc_civac(1)?;
    a.dsb_sy();
    zero_columns(
        &mut a,
        &arena_map,
        ws.gathered,
        2 * h,
        2 * kph,
        plan.tokens,
        stalled,
    )?;
    zero_columns(
        &mut a,
        &arena_map,
        ws.activated,
        2 * i,
        2 * kpi,
        plan.tokens,
        stalled,
    )?;
    // Wait for this call's post: (post >> 8) = count.
    let (poll, posted) = (a.label(), a.label());
    a.load(Width::Dword, 2, 31, L_CALL)?;
    guest(&mut a, 1, mailbox + MB_GO)?;
    a.mov_imm64(4, MAILBOX_POLLS)?;
    a.bind(poll)?;
    a.dc_civac(1)?;
    a.dsb_sy();
    a.load(Width::Dword, 3, 1, 0)?;
    a.lsr_imm64(5, 3, 8)?;
    a.cmp_reg64(5, 2)?;
    a.b_cond(Condition::Eq, posted)?;
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, poll)?;
    a.b(stalled)?;
    a.bind(posted)?;
    a.mov_imm64(5, 0xff)?;
    a.and_reg64(3, 3, 5)?;
    a.cmp_imm64(3, GO_EXPERTS as u16)?;
    a.b_cond(Condition::Ne, finished)?;
    // The lead's frame state and arena span.
    a.add_imm64(1, 31, STATE_FIRST as u16)?;
    guest(&mut a, 2, mailbox + MB_FRAME)?;
    a.mov_imm64(3, u64::from(STATE_END - STATE_FIRST))?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    set_arena(&mut a)?;
    let (first, end) = plan.arena_span();
    arena(&mut a, 1, first)?;
    guest(&mut a, 2, mailbox + MAILBOX_STATE)?;
    a.mov_imm64(3, end - first)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    experts(
        &mut a,
        Entries {
            copy: copy_entry,
            matrix: matrix_entry,
            dequantize: dequantize_entry,
            gemv: gemv_entry,
        },
        &arena_map,
        &ws,
        plan,
        returned,
        outside,
        Some(1),
    )?;
    a.dsb_sy();
    a.load(Width::Dword, 2, 31, L_CALL)?;
    a.lsl_imm64(2, 2, 8)?;
    a.mov_imm64(3, 1)?;
    a.orr_reg64(2, 2, 3)?;
    guest(&mut a, 1, mailbox + MB_DONE)?;
    a.store(Width::Dword, 2, 1, 0)?;
    a.dc_civac(1)?;
    a.dsb_sy();
    a.b(finished)?;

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
    native_mxfp4::append_callable(&mut a, dequantize_entry, &dequantize)?;
    native_mxfp4::append_callable(&mut a, gemv_entry, &gemv)?;
    native_mxfp4::append_callable(&mut a, matrix_entry, &matrix)?;
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

#[derive(Copy, Clone)]
struct Entries {
    copy: Label,
    matrix: Label,
    dequantize: Label,
    gemv: Label,
}

/// One register-file entry of an embedded call.
#[derive(Copy, Clone)]
enum Arg {
    Reg(u8),
    Port(u32),
    Const(u64),
}

/// Start the phase clock of a phased body.
fn phase_start(a: &mut RngdAssembler, plan: &MoePlan) -> Result<(), String> {
    if plan.phases.is_none() {
        return Ok(());
    }
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.store(Width::Dword, 9, 31, L_PHASE)
}

/// Add the ticks since the last mark to phase `index` and restart the
/// clock. Uses X9..X12.
fn phase_mark(
    a: &mut RngdAssembler,
    plan: &MoePlan,
    index: u64,
) -> Result<(), String> {
    let Some(base) = plan.phases else {
        return Ok(());
    };
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    a.load(Width::Dword, 10, 31, L_PHASE)?;
    a.store(Width::Dword, 9, 31, L_PHASE)?;
    a.sub_reg64(9, 9, 10)?;
    a.mov_imm64(10, base + 16 * index)?;
    a.emit_word(0xa940_314b); // ldp x11, x12, [x10]
    a.emit_word(0x9100_056b); // add x11, x11, #1
    a.emit_word(0x8b09_018c); // add x12, x12, x9
    a.emit_word(0xa900_314b); // stp x11, x12, [x10]
    a.dc_civac(10)
}

fn fill_slots(
    a: &mut RngdAssembler,
    base: u32,
    args: &[Arg],
) -> Result<(), String> {
    for (slot, arg) in args.iter().enumerate() {
        let offset = base + 8 * slot as u32;
        match *arg {
            Arg::Reg(register) => {
                a.store(Width::Dword, register, 31, offset)?
            }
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
fn matrix_call(
    a: &mut RngdAssembler,
    entry: Label,
    returned: Label,
    args: [Arg; 6],
) -> Result<(), String> {
    fill_slots(a, RF, &args)?;
    a.add_imm64(19, 31, RF as u16)?;
    a.bl(entry)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Ne, returned)
}

/// Call the dequantization; status 1 goes to `outside`, others return.
fn dequantize_call(
    a: &mut RngdAssembler,
    entry: Label,
    returned: Label,
    outside: Label,
    args: [Arg; 7],
) -> Result<(), String> {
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

/// Call the fused expert GEMV; status 0 continues at `done`, status 1
/// falls through to the caller's dequantization and matrix calls with X3,
/// X5 and X6 reloaded from the code-plane, exponent-plane and pitch slots;
/// other statuses return.
fn gemv_call(
    a: &mut RngdAssembler,
    entry: Label,
    returned: Label,
    done: Label,
    args: [Arg; 9],
) -> Result<(), String> {
    fill_slots(a, GV, &args)?;
    a.add_imm64(19, 31, GV as u16)?;
    a.bl(entry)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.cmp_imm64(0, 1)?;
    a.b_cond(Condition::Ne, returned)?;
    a.load(Width::Dword, 3, 31, GV + 8)?;
    a.load(Width::Dword, 5, 31, GV + 16)?;
    a.load(Width::Dword, 6, 31, GV + 56)
}

/// Stage `bytes` of operand `index` into the arena at `offset`.
fn stage_row(
    a: &mut RngdAssembler,
    entry: Label,
    offset: u64,
    index: u32,
    bytes: u64,
) -> Result<(), String> {
    arena(a, 1, offset)?;
    port(a, 2, index)?;
    a.mov_imm64(3, bytes)?;
    copy(a, entry, 1, 2, 3)
}

/// Zero bytes [from, pitch) of `rows` rows at guest `base` with one tensor
/// DMA from the arena's zero row (32-byte fragments, stride-0 source rows).
fn zero_columns(
    a: &mut RngdAssembler,
    arena_map: &Arena,
    base: u64,
    from: u64,
    pitch: u64,
    rows: u64,
    stalled: Label,
) -> Result<(), String> {
    if pitch == from {
        return Ok(());
    }
    let fragments = (pitch - from) / 32;
    arena(a, 2, arena_map.zero)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 2, offset)?;
    }
    arena(a, 22, arena_map.descriptor)?;
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 22, offset)?;
    }
    a.store(Width::Dword, 2, 22, 0x10)?;
    guest(a, 1, base + from)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    let limits: [(u64, u64, u64); 3] =
        [(1, 32, 32), (fragments, 32, 32), (rows, 0, pitch)];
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
    a.clean_range(22, 256)?;
    a.clean_range(2, 256)?;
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
    )
}

/// Residual and RMSNorm over the block, GROUP rows at a time:
/// `out = bf16(h + bf16(p + b_o))` to the output rows, then the normalized
/// rows to the workspace. Row0 holds b_o, row1 γ.
fn residual_norm(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
    ws: &Workspace,
    plan: &MoePlan,
) -> Result<(), String> {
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
    a.add_reg64(21, 21, 22)?;
    a.store(Width::Dword, 21, 31, L_J)?;
    a.b(next)?;
    a.bind(done)?;
    norm_rows(a, entry, map, ws, plan)
}

/// RMSNorm of the block's output rows, [`NORM_ROWS`] at a time: the rows
/// into buf0, their column-order square sums in FP32 lanes
/// ([`crate::compiler::native_gpt_rows::column_square_sums`]), then per row
/// `inv = 1/sqrt(Σ/H + ε)` and `bf16((x·inv)·γ)` into buf3 and the
/// normalized rows. Row1 holds γ.
fn norm_rows(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
    ws: &Workspace,
    plan: &MoePlan,
) -> Result<(), String> {
    let h = plan.hidden;
    let (next, done) = (a.label(), a.label());
    a.store(Width::Dword, 31, 31, L_J)?;
    a.bind(next)?;
    a.load(Width::Dword, 21, 31, L_J)?;
    a.load(Width::Dword, 2, 31, L_TB)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(22, 2, 21)?;
    a.mov_imm64(3, NORM_ROWS)?;
    a.cmp_reg64(22, 3)?;
    a.csel64(22, 22, 3, Condition::Cc)?; // X22 = rows of the group
    // Output rows of the group into buf0.
    a.load(Width::Dword, 2, 31, L_T0)?;
    a.add_reg64(2, 2, 21)?;
    scale(a, 2, 2, 2 * h)?;
    a.load(Width::Dword, 3, 31, L_OUTPUT)?;
    a.add_reg64(2, 2, 3)?;
    arena(a, 1, map.buf0)?;
    scale(a, 3, 22, 2 * h)?;
    copy(a, entry, 1, 2, 3)?;
    // Square sums: rows past the group read buf0's first row and leave
    // their lanes unused.
    for (row, pointer) in (6_u8..6 + NORM_ROWS as u8).enumerate() {
        arena(a, pointer, map.buf0)?;
        let keep = a.label();
        a.cmp_imm64(22, row as u16)?;
        a.b_cond(Condition::Ls, keep)?;
        a.mov_imm64(5, row as u64 * 2 * h)?;
        a.add_reg64(pointer, pointer, 5)?;
        a.bind(keep)?;
    }
    a.mov_imm64(1, h)?;
    crate::compiler::native_gpt_rows::column_square_sums(
        a,
        &[6, 7, 8, 9],
        1,
        18,
    )?;
    a.emit_word(0x3d80_0000 | ((L_SUMS / 16) << 10) | (31 << 5) | 18); // str q18, [sp, #L_SUMS]
    vector_constants(a)?;
    a.mov_imm64(23, 0)?;
    let (norm_row, norm_done) = (a.label(), a.label());
    a.bind(norm_row)?;
    a.cmp_reg64(23, 22)?;
    a.b_cond(Condition::Cs, norm_done)?;
    a.lsl_imm64(2, 23, 2)?;
    a.add_imm64(1, 31, L_SUMS as u16)?; // SP + L_SUMS
    a.add_reg64(1, 1, 2)?;
    a.load_fp32(0, 1, 0)?;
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
    arena(a, 1, map.buf0)?;
    scale(a, 5, 23, 2 * h)?;
    a.add_reg64(1, 1, 5)?;
    arena(a, 2, map.row1)?;
    arena(a, 3, map.buf3)?;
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
    arena(a, 2, map.buf3)?;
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
fn partial_sum(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
    ws: &Workspace,
    plan: &MoePlan,
    shard: &Shard,
) -> Result<(), String> {
    use crate::compiler::descriptor::{PLACEMENT_CHIP, PLACEMENT_SHARED};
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
        if chip == 0 {
            continue;
        }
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
pub(crate) fn round_scalar(
    a: &mut RngdAssembler,
    src: u8,
) -> Result<(), String> {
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

/// Router scores, top-k and weights of every token in the block. Score rows
/// move [`ROUTE_ROWS`] at a time into buf0. Per token, four experts a step:
/// `s = bf16(r + b)`, the `total_cmp` keys (`bits | 0x80000000` for a
/// positive score, `!bits` for a negative one) and the non-finite flag; one
/// scan over the keys keeps the `active` largest by insertion with strict
/// `>` (ties keep the lower expert ahead); weights through [`exp8`]. A token
/// with a non-finite score takes zero routes. Fills routes, route counts and
/// the per-expert counts.
fn route(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
    ws: &Workspace,
    e: u64,
    act: u64,
) -> Result<(), String> {
    let rows = ROUTE_ROWS.min(map.buf0_bytes / (4 * e)).max(1);
    arena(a, 1, map.counts)?;
    for index in 0..e {
        a.store(Width::Dword, 31, 1, (8 * index) as u32)?;
    }
    let (next, done) = (a.label(), a.label());
    a.store(Width::Dword, 31, 31, L_TOKEN)?;
    a.bind(next)?;
    a.load(Width::Dword, 21, 31, L_TOKEN)?;
    a.load(Width::Dword, 2, 31, L_TB)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    // A new batch of score rows at every multiple of `rows`.
    let staged = a.label();
    a.mov_imm64(1, rows)?;
    a.udiv_reg64(3, 21, 1)?;
    a.mul_reg64(3, 3, 1)?;
    a.cmp_reg64(3, 21)?;
    a.b_cond(Condition::Ne, staged)?;
    a.sub_reg64(3, 2, 21)?;
    a.cmp_reg64(3, 1)?;
    a.csel64(3, 3, 1, Condition::Cc)?;
    scale(a, 3, 3, 4 * e)?;
    scale(a, 2, 21, 4 * e)?;
    a.mov_imm64(4, ws.scores)?;
    a.add_reg64(2, 2, 4)?;
    a.add_reg64(2, 2, 20)?;
    arena(a, 1, map.buf0)?;
    copy(a, entry, 1, 2, 3)?;
    a.bind(staged)?;
    // Scores, keys and the finite flag, four experts a step.
    vector_constants(a)?;
    splat(a, ROUTE_EXPONENT, 9, 0x7f80_0000)?;
    splat(a, ROUTE_SIGN, 9, 0x8000_0000)?;
    a.emit_word(0x6f00_e400 | u32::from(ROUTE_NONFINITE)); // movi #0
    a.mov_imm64(1, rows)?;
    a.udiv_reg64(2, 21, 1)?;
    a.mul_reg64(2, 2, 1)?;
    a.sub_reg64(2, 21, 2)?;
    scale(a, 2, 2, 4 * e)?;
    arena(a, 1, map.buf0)?;
    a.add_reg64(1, 1, 2)?; // the token's row in the batch
    arena(a, 2, map.router_bias)?;
    arena(a, 3, map.scores)?;
    arena(a, 4, map.keys)?;
    a.mov_imm64(5, e / 4)?;
    let step = a.label();
    a.bind(step)?;
    ldr_q_post(a, 0, 1, 16);
    a.emit_word(0xfc40_8441); // ldr d1, [x2], #8
    a.emit_word(three(0x2e61_3800, 1, 1, 0)); // shll v1.4s, v1.4h, #16
    a.emit_word(three(0x4e20_d400, 0, 0, 1)); // fadd
    round_bf16(a, 0, 2);
    str_q_post(a, 0, 3, 16);
    a.emit_word(three(0x4e20_1c00, 2, 0, ROUTE_EXPONENT)); // and
    a.emit_word(three(0x6ea0_8c00, 2, 2, ROUTE_EXPONENT)); // cmeq
    a.emit_word(three(0x4ea0_1c00, ROUTE_NONFINITE, ROUTE_NONFINITE, 2)); // orr
    a.emit_word(three(0x4f21_0400, 3, 0, 0)); // sshr v3.4s, v0.4s, #31
    a.emit_word(three(0x6e20_1c00, 4, 0, 3)); // eor
    a.emit_word(three(0x4e60_1c00, 5, ROUTE_SIGN, 3)); // bic v5 = sign & !m
    a.emit_word(three(0x4ea0_1c00, 4, 4, 5)); // orr
    str_q_post(a, 4, 4, 16);
    a.sub_imm64(5, 5, 1)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, step)?;
    a.emit_word(0x6eb0_a800 | (u32::from(ROUTE_NONFINITE) << 5) | 2); // umaxv s2, v15.4s
    a.emit_word(0x1e26_0045); // fmov w5, s2
    // Route count of the token.
    arena(a, 1, map.route_count)?;
    a.lsl_imm64(2, 21, 3)?;
    a.add_reg64(1, 1, 2)?;
    let (routed, token_done) = (a.label(), a.label());
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, routed)?;
    a.store(Width::Dword, 31, 1, 0)?;
    a.b(token_done)?;
    a.bind(routed)?;
    a.mov_imm64(2, act)?;
    a.store(Width::Dword, 2, 1, 0)?;
    // Selection: X24 held, X25 the last held key once `act` are held; the
    // held keys and experts at the arena's top-k rows.
    a.mov_imm64(24, 0)?;
    a.mov_imm64(25, 0)?;
    arena(a, 26, map.keys)?;
    a.mov_imm64(22, 0)?; // expert
    let (scan, scanned, keep) = (a.label(), a.label(), a.label());
    a.bind(scan)?;
    a.cmp_imm64(22, e as u16)?;
    a.b_cond(Condition::Cs, scanned)?;
    a.load(Width::Word, 5, 26, 0)?;
    a.cmp_reg64(5, 25)?;
    a.b_cond(Condition::Ls, keep)?;
    // Insert at the first held position whose key the new key exceeds.
    arena(a, 3, map.topk)?;
    a.mov_reg64(4, 24)?; // position
    let (full, placed, shift, shifted) =
        (a.label(), a.label(), a.label(), a.label());
    a.cmp_imm64(24, act as u16)?;
    a.b_cond(Condition::Cs, full)?;
    a.add_imm64(24, 24, 1)?;
    a.b(placed)?;
    a.bind(full)?;
    a.sub_imm64(4, 4, 1)?;
    a.bind(placed)?;
    a.bind(shift)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, shifted)?;
    a.lsl_imm64(6, 4, 3)?;
    a.add_reg64(6, 6, 3)?; // entry pos: {key, expert}
    a.sub_imm64(7, 6, 8)?;
    a.load(Width::Word, 8, 7, 0)?; // key at pos − 1
    a.cmp_reg64(5, 8)?;
    a.b_cond(Condition::Ls, shifted)?;
    a.load(Width::Dword, 8, 7, 0)?;
    a.store(Width::Dword, 8, 6, 0)?;
    a.sub_imm64(4, 4, 1)?;
    a.b(shift)?;
    a.bind(shifted)?;
    a.lsl_imm64(6, 4, 3)?;
    a.add_reg64(6, 6, 3)?;
    a.store(Width::Word, 5, 6, 0)?;
    a.store(Width::Word, 22, 6, 4)?;
    // Once full, the last held key bounds the scan.
    let not_full = a.label();
    a.cmp_imm64(24, act as u16)?;
    a.b_cond(Condition::Cc, not_full)?;
    a.load(Width::Word, 25, 3, (8 * (act - 1)) as u32)?;
    a.bind(not_full)?;
    a.bind(keep)?;
    a.add_imm64(26, 26, 4)?;
    a.add_imm64(22, 22, 1)?;
    a.b(scan)?;
    a.bind(scanned)?;
    // Routes of the token in rank order, and the expert counts.
    arena(a, 3, map.routes)?;
    scale(a, 5, 21, 8 * act)?;
    a.add_reg64(23, 3, 5)?; // X23 = routes of the token
    arena(a, 3, map.topk)?;
    for k in 0..act {
        a.load(Width::Word, 7, 3, (8 * k + 4) as u32)?;
        a.store(Width::Word, 7, 23, (8 * k) as u32)?;
        arena(a, 1, map.counts)?;
        a.lsl_imm64(5, 7, 3)?;
        a.add_reg64(1, 1, 5)?;
        a.load(Width::Dword, 5, 1, 0)?;
        a.add_imm64(5, 5, 1)?;
        a.store(Width::Dword, 5, 1, 0)?;
    }
    // Weights: peak = max over the selected scores; v2/v3 lanes hold s − peak.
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
        a.emit_word(
            0x4e00_1c00 | (((lane << 3) | 4) << 16) | (5 << 5) | register,
        ); // ins
    }
    exp8(a, &ELEMENTWISE_EXP, [2, 3]);
    // total = Σ w in rank order from 0.0; w /= total; weight = bf16(w).
    a.emit_word(0x2f00_e400); // movi d0, #0
    for k in 0..act {
        let (register, lane) = (2 + (k / 4) as u32, (k % 4) as u32);
        a.emit_word(
            0x0e04_3c05 | ((((lane << 3) | 4) & 0x1f) << 16) | (register << 5),
        ); // umov w5
        a.fmov_s_from_w(1, 5)?;
        a.fadd_s(0, 0, 1)?;
    }
    for k in 0..act {
        let (register, lane) = (2 + (k / 4) as u32, (k % 4) as u32);
        a.emit_word(
            0x0e04_3c05 | ((((lane << 3) | 4) & 0x1f) << 16) | (register << 5),
        );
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
fn selected_score(
    a: &mut RngdAssembler,
    map: &Arena,
    dst: u8,
    k: u64,
) -> Result<(), String> {
    a.load(Width::Word, 5, 23, (8 * k) as u32)?;
    a.lsl_imm64(5, 5, 2)?;
    arena(a, 6, map.scores)?;
    a.add_reg64(6, 6, 5)?;
    a.load_fp32(dst, 6, 0)
}

/// Per-expert offsets and the entries `t·A + k` of every route, grouped by
/// expert in token order.
fn dispatch_lists(
    a: &mut RngdAssembler,
    map: &Arena,
    e: u64,
    act: u64,
) -> Result<(), String> {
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
fn entry_at(
    a: &mut RngdAssembler,
    map: &Arena,
    dst: u8,
    j: u8,
) -> Result<(), String> {
    a.load(Width::Dword, 1, 31, L_FIRST)?;
    a.add_reg64(1, 1, j)?;
    a.lsl_imm64(1, 1, 3)?;
    arena(a, 2, map.entries)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, dst, 1, 0)
}

/// Stage `count` bias elements of operand `index` from element X{first}
/// into the arena at `offset`, then keep every `pitch`-th element.
fn stage_bias(
    a: &mut RngdAssembler,
    entry: Label,
    offset: u64,
    index: u32,
    first: u8,
    count: u64,
) -> Result<(), String> {
    port(a, 2, index)?;
    a.load(Width::Dword, 4, 31, L_PITCH)?;
    a.mul_reg64(3, first, 4)?;
    a.lsl_imm64(3, 3, 1)?;
    a.add_reg64(2, 2, 3)?;
    scale(a, 3, 4, 2 * count)?;
    arena(a, 1, offset)?;
    copy(a, entry, 1, 2, 3)?;
    // In place: row[u] = row[u · pitch]. Pitch 1 keeps the row; pitch 2
    // takes the even elements eight a step (LD2); other pitches and the
    // tail move element by element.
    let (done, scalar) = (a.label(), a.label());
    arena(a, 1, offset)?;
    a.mov_reg64(2, 1)?;
    a.load(Width::Dword, 4, 31, L_PITCH)?;
    a.cmp_imm64(4, 1)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(6, count)?;
    a.cmp_imm64(4, 2)?;
    a.b_cond(Condition::Ne, scalar)?;
    if count >= 8 {
        let steps = a.label();
        a.mov_imm64(7, count / 8)?;
        a.bind(steps)?;
        a.emit_word(0x4cdf_8400 | (2 << 5)); // ld2 {v0.8h, v1.8h}, [x2], #32
        str_q_post(a, 0, 1, 16);
        a.sub_imm64(7, 7, 1)?;
        a.cmp_imm64(7, 0)?;
        a.b_cond(Condition::Ne, steps)?;
        a.mov_imm64(6, count % 8)?;
    }
    a.bind(scalar)?;
    a.lsl_imm64(4, 4, 1)?;
    let next = a.label();
    a.bind(next)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Half, 5, 2, 0)?;
    a.store(Width::Half, 5, 1, 0)?;
    a.add_imm64(1, 1, 2)?;
    a.add_reg64(2, 2, 4)?;
    a.sub_imm64(6, 6, 1)?;
    a.b(next)?;
    a.bind(done)
}

/// Every expert with routes: gather its rows, the up and gate projections,
/// SwiGLU, the down projection and the weighted stash rows.
/// With `share = Some(p)` the experts with rows alternate between the two
/// clusters in expert order and this body takes those of parity `p`.
#[allow(
    clippy::too_many_arguments,
    reason = "each argument is one independent input of this step, and a \
              bundle of them would only rename them"
)]
fn experts(
    a: &mut RngdAssembler,
    entries: Entries,
    map: &Arena,
    ws: &Workspace,
    plan: &MoePlan,
    returned: Label,
    outside: Label,
    share: Option<u64>,
) -> Result<(), String> {
    let (h, i, act) = (plan.hidden, plan.intermediate, plan.active);
    let (kph, kpi) = (plan.padded_hidden(), plan.padded_intermediate());
    let (next, done, skip) = (a.label(), a.label(), a.label());
    a.load(Width::Dword, 21, 31, L_LO)?;
    a.store(Width::Dword, 21, 31, L_E)?;
    a.store(Width::Dword, 31, 31, L_RANK)?;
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
    if let Some(parity) = share {
        a.load(Width::Dword, 4, 31, L_RANK)?;
        a.add_imm64(5, 4, 1)?;
        a.store(Width::Dword, 5, 31, L_RANK)?;
        a.mov_imm64(5, 1)?;
        a.and_reg64(4, 4, 5)?;
        a.cmp_imm64(4, parity as u16)?;
        a.b_cond(Condition::Ne, skip)?;
    }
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
    phase_mark(a, plan, 5)?;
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
        a.load(Width::Dword, 4, 31, L_COUNT)?;
        let fused = a.label();
        gemv_call(
            a,
            entries.gemv,
            returned,
            fused,
            [
                Arg::Const(ws.gathered),
                Arg::Reg(3),
                Arg::Reg(5),
                Arg::Const(target),
                Arg::Reg(4),
                Arg::Const(i),
                Arg::Const(h),
                Arg::Reg(6),
                Arg::Const(kph),
            ],
        )?;
        dequantize_call(
            a,
            entries.dequantize,
            returned,
            outside,
            [
                Arg::Reg(3),
                Arg::Reg(5),
                Arg::Const(i),
                Arg::Const(h),
                Arg::Reg(6),
                Arg::Const(ws.dequantized),
                Arg::Const(kph),
            ],
        )?;
        phase_mark(a, plan, 6)?;
        a.load(Width::Dword, 3, 31, L_COUNT)?;
        matrix_call(
            a,
            entries.matrix,
            returned,
            [
                Arg::Const(ws.gathered),
                Arg::Const(ws.dequantized),
                Arg::Const(target),
                Arg::Reg(3),
                Arg::Const(i),
                Arg::Const(kph),
            ],
        )?;
        a.bind(fused)?;
        phase_mark(a, plan, 7)?;
    }
    // SwiGLU rows into the activated matrix (rows of KpI columns).
    local_expert(a, 21)?;
    scale(a, 21, 21, i)?;
    stage_bias(a, entries.copy, map.row0, 9, 21, i)?;
    local_expert(a, 21)?;
    scale(a, 21, 21, i)?;
    stage_bias(a, entries.copy, map.row1, 12, 21, i)?;
    swiglu_rows(a, entries.copy, map, ws, i, kpi)?;
    phase_mark(a, plan, 8)?;
    // Down: planes from row e·H.
    local_expert(a, 1)?;
    scale(a, 1, 1, h)?;
    scale(a, 3, 1, i / 2)?;
    a.load(Width::Dword, 4, 31, PORTS + 8 * 13)?;
    a.add_reg64(3, 3, 4)?;
    scale(a, 5, 1, i / 32)?;
    a.load(Width::Dword, 4, 31, PORTS + 8 * 14)?;
    a.add_reg64(5, 5, 4)?;
    a.mov_imm64(6, 1)?;
    a.load(Width::Dword, 4, 31, L_COUNT)?;
    let fused = a.label();
    gemv_call(
        a,
        entries.gemv,
        returned,
        fused,
        [
            Arg::Const(ws.activated),
            Arg::Reg(3),
            Arg::Reg(5),
            Arg::Const(ws.down),
            Arg::Reg(4),
            Arg::Const(h),
            Arg::Const(i),
            Arg::Reg(6),
            Arg::Const(kpi),
        ],
    )?;
    dequantize_call(
        a,
        entries.dequantize,
        returned,
        outside,
        [
            Arg::Reg(3),
            Arg::Reg(5),
            Arg::Const(h),
            Arg::Const(i),
            Arg::Const(1),
            Arg::Const(ws.dequantized),
            Arg::Const(kpi),
        ],
    )?;
    phase_mark(a, plan, 6)?;
    a.load(Width::Dword, 3, 31, L_COUNT)?;
    matrix_call(
        a,
        entries.matrix,
        returned,
        [
            Arg::Const(ws.activated),
            Arg::Const(ws.dequantized),
            Arg::Const(ws.down),
            Arg::Reg(3),
            Arg::Const(h),
            Arg::Const(kpi),
        ],
    )?;
    a.bind(fused)?;
    phase_mark(a, plan, 7)?;
    // Weighted stash rows.
    arena(a, 1, map.row0)?;
    port(a, 2, 15)?;
    local_expert(a, 3)?;
    scale(a, 3, 3, 2 * h)?;
    a.add_reg64(2, 2, 3)?;
    a.mov_imm64(3, 2 * h)?;
    copy(a, entries.copy, 1, 2, 3)?;
    stash_rows(a, entries.copy, map, ws, h)?;
    phase_mark(a, plan, 9)?;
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

/// Yield until the peer transfer of request identity X0 completes.
fn peer_wait(a: &mut RngdAssembler) -> Result<(), String> {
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
fn exchange_slot(
    a: &mut RngdAssembler,
    dst: u8,
    chip: u8,
    chips: u64,
    unit: u64,
) -> Result<(), String> {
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
fn exchange(
    a: &mut RngdAssembler,
    plan: &MoePlan,
    shard: &Shard,
    stalled: Label,
    source: u64,
    row_bytes: u64,
) -> Result<(), String> {
    use crate::compiler::descriptor::{
        PLACEMENT_CHIP, PLACEMENT_OUTBOX, PLACEMENT_SEQUENCE, PLACEMENT_SHARED,
    };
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
    // Round 0 posts the block's rows to every peer and round 1 the token;
    // each round posts every transfer and then waits for each, so the
    // tokens follow the rows.
    for round in 0..2 {
        for peer in 0..shard.chips {
            let skip = a.label();
            a.cmp_imm64(26, peer as u16)?;
            a.b_cond(Condition::Eq, skip)?;
            // X22 = the peer's exchange area through its window.
            a.load(Width::Dword, 22, 21, PLACEMENT_SHARED as u32)?;
            a.mov_imm64(9, shard.window(peer)?.wrapping_add(shard.area))?;
            a.add_reg64(22, 22, 9)?;
            if round == 0 {
                // Stash rows of the block into this chip's region.
                exchange_slot(a, 1, 26, shard.chips, region)?;
                a.add_reg64(1, 22, 1)?;
                guest(a, 0, source)?;
                a.load(Width::Dword, 2, 31, L_TB)?;
                scale(a, 2, 2, row_bytes)?;
            } else {
                // The token into this chip's flag.
                exchange_slot(a, 1, 26, shard.chips, 64)?;
                a.add_reg64(1, 22, 1)?;
                a.mov_imm64(9, flags)?;
                a.add_reg64(1, 1, 9)?;
                a.add_imm64(0, 21, PLACEMENT_OUTBOX as u16)?;
                a.mov_imm64(2, 64)?;
            }
            a.dsb_sy();
            runtime_call(a, PEER_DMA_SLOT)?;
            a.store(Width::Dword, 0, 31, L_REQUESTS + 8 * peer as u32)?;
            a.bind(skip)?;
        }
        for peer in 0..shard.chips {
            let skip = a.label();
            a.cmp_imm64(26, peer as u16)?;
            a.b_cond(Condition::Eq, skip)?;
            a.load(Width::Dword, 0, 31, L_REQUESTS + 8 * peer as u32)?;
            peer_wait(a)?;
            a.bind(skip)?;
        }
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
fn swiglu_rows(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
    ws: &Workspace,
    i: u64,
    kpi: u64,
) -> Result<(), String> {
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
fn stash_rows(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
    ws: &Workspace,
    h: u64,
) -> Result<(), String> {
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
fn combine(
    a: &mut RngdAssembler,
    entry: Label,
    map: &Arena,
    ws: &Workspace,
    plan: &MoePlan,
) -> Result<(), String> {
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
            use crate::compiler::descriptor::{
                PLACEMENT_CHIP, PLACEMENT_SHARED,
            };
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
    // A token with every route: the rank rows' pointers X8.. advance eight
    // columns a step, the sum unrolled over the ranks.
    let (general, combined) = (a.label(), a.label());
    a.cmp_imm64(22, act as u16)?;
    a.b_cond(Condition::Ne, general)?;
    for k in 0..act {
        a.mov_imm64(4, k * 2 * h)?;
        a.add_reg64(8 + k as u8, 1, 4)?;
    }
    let unrolled = a.label();
    a.bind(unrolled)?;
    a.emit_word(0x6f00_e400); // movi v0.2d, #0
    a.emit_word(0x6f00_e401); // movi v1.2d, #0
    for k in 0..act {
        ldr_q_post(a, 2, 8 + k as u8, 16);
        widen(a, 16, 18, 2);
        a.emit_word(three(0x4e20_d400, 0, 0, 16));
        a.emit_word(three(0x4e20_d400, 1, 1, 18));
    }
    round_bf16(a, 0, 6);
    round_bf16(a, 1, 6);
    ldr_q(a, 2, 3);
    widen(a, 16, 18, 2);
    a.emit_word(three(0x4e20_d400, 0, 16, 0));
    a.emit_word(three(0x4e20_d400, 1, 18, 1));
    narrow(a, 0, 1, 6, 7);
    str_q_post(a, 6, 3, 16);
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, unrolled)?;
    a.b(combined)?;
    a.bind(general)?;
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
    a.bind(combined)?;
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
pub(crate) struct MixtureCase {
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
    (0..count)
        .flat_map(|_| bf16_bits(generator.unit() * scale).to_le_bytes())
        .collect()
}

impl MixtureCase {
    pub fn generate(
        seed: u64,
        tokens: usize,
        hidden: usize,
        intermediate: usize,
        experts: usize,
        active: usize,
        pitch: usize,
    ) -> Self {
        let mut g = Generator::new(seed);
        let (query_heads, head_width) = (2, hidden / 2);
        let qw = query_heads * head_width;
        let codes =
            |g: &mut Generator, rows: usize, columns: usize| -> Vec<u8> {
                (0..rows * columns / 2)
                    .map(|_| g.below(256) as u8)
                    .collect()
            };
        let exponents =
            |g: &mut Generator, rows: usize, columns: usize| -> Vec<u8> {
                (0..rows * columns / 32)
                    .map(|_| 118 + g.below(10) as u8)
                    .collect()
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
        Self {
            tokens,
            hidden,
            intermediate,
            query_heads,
            head_width,
            experts,
            active,
            epsilon: 1e-5,
            alpha: 1.702,
            limit: 7.0,
            pitch,
            operands,
        }
    }

    /// The `Mixture` record bytes under `layout`.
    pub fn shape(&self, layout: &ShapeLayout) -> Vec<u8> {
        let values: [u64; 12] = [
            self.tokens as u64,
            self.hidden as u64,
            self.intermediate as u64,
            self.query_heads as u64,
            1,
            self.head_width as u64,
            self.experts as u64,
            self.active as u64,
            u64::from(self.epsilon.to_bits()),
            u64::from(self.alpha.to_bits()),
            u64::from(self.limit.to_bits()),
            self.pitch as u64,
        ];
        let mut bytes = vec![0_u8; 128];
        for (index, value) in values.into_iter().enumerate() {
            let at = layout.0[index] as usize;
            if FLOAT_FIELDS.contains(&index) {
                bytes[at..at + 4]
                    .copy_from_slice(&(value as u32).to_le_bytes());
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
    let (t, hd, id, e, act, pitch) = (
        case.tokens,
        case.hidden,
        case.intermediate,
        case.experts,
        case.active,
        case.pitch,
    );
    let qw = case.query_heads * case.head_width;
    let op = &case.operands;
    let table = native_mxfp4::source_table().unwrap_or_default();
    let table = |exponent: u8, code: u8| -> f32 {
        let at = 4 * (usize::from(exponent) * 16 + usize::from(code));
        f32::from_le_bytes([
            table[at],
            table[at + 1],
            table[at + 2],
            table[at + 3],
        ])
    };
    let project = |input: &[f32],
                   codes: &[u8],
                   scales: &[u8],
                   first: usize,
                   rows: usize,
                   columns: usize,
                   pitch: usize|
     -> Vec<f32> {
        (0..rows)
            .map(|row| {
                let physical = first + row * pitch;
                let mut sum = 0.0_f32;
                for column in 0..columns {
                    let byte = codes[physical * columns / 2 + column / 2];
                    let code = if column % 2 == 0 {
                        byte & 15
                    } else {
                        byte >> 4
                    };
                    sum += table(
                        scales[physical * columns / 32 + column / 32],
                        code,
                    ) * input[column];
                }
                sum
            })
            .collect()
    };
    let mut output = vec![0.0_f32; t * hd];
    for token in 0..t {
        for c in 0..hd {
            let mut sum = 0.0_f32;
            for k in 0..qw {
                sum += bf16_at(&op[2], c * qw + k)
                    * bf16_at(&op[0], token * qw + k);
            }
            let biased = bf16_round(sum + bf16_at(&op[3], c));
            output[token * hd + c] =
                bf16_round(bf16_at(&op[1], token * hd + c) + biased);
        }
    }
    for token in 0..t {
        let row = &output[token * hd..(token + 1) * hd];
        let mut squares = 0.0_f32;
        for &x in row {
            squares += x * x;
        }
        let inverse = 1.0 / (squares / hd as f32 + case.epsilon).sqrt();
        let normalized: Vec<f32> = (0..hd)
            .map(|c| bf16_round(row[c] * inverse * bf16_at(&op[4], c)))
            .collect();
        let scores: Vec<f32> = (0..e)
            .map(|x| {
                let mut sum = 0.0_f32;
                for c in 0..hd {
                    sum += bf16_at(&op[5], x * hd + c) * normalized[c];
                }
                bf16_round(sum + bf16_at(&op[6], x))
            })
            .collect();
        let mut total = vec![0.0_f32; hd];
        if scores.iter().all(|score| score.is_finite()) {
            let mut chosen: Vec<usize> = Vec::new();
            for _ in 0..act {
                let mut best: Option<usize> = None;
                for (index, score) in scores.iter().enumerate() {
                    if chosen.contains(&index) {
                        continue;
                    }
                    if best.is_none_or(|current| {
                        score.total_cmp(&scores[current])
                            == core::cmp::Ordering::Greater
                    }) {
                        best = Some(index);
                    }
                }
                chosen.extend(best);
            }
            let peak = chosen
                .iter()
                .fold(f32::NEG_INFINITY, |best, &x| best.max(scores[x]));
            let mut weights: Vec<f32> =
                chosen.iter().map(|&x| exp(scores[x] - peak)).collect();
            let sum = weights.iter().fold(0.0_f32, |acc, w| acc + w);
            for weight in &mut weights {
                *weight /= sum;
            }
            for (&expert, &weight) in chosen.iter().zip(&weights) {
                let weight = bf16_round(weight);
                let first = expert * id * pitch;
                let up =
                    project(&normalized, &op[7], &op[8], first, id, hd, pitch);
                let gate = project(
                    &normalized,
                    &op[10],
                    &op[11],
                    first,
                    id,
                    hd,
                    pitch,
                );
                let activated: Vec<f32> = (0..id)
                    .map(|u| {
                        let at = first + u * pitch;
                        let value = bf16_round(up[u] + bf16_at(&op[9], at));
                        let gated = bf16_round(gate[u] + bf16_at(&op[12], at));
                        let g = gated.min(case.limit);
                        let v = value.clamp(-case.limit, case.limit);
                        bf16_round(g / (1.0 + exp(-case.alpha * g)) * (v + 1.0))
                    })
                    .collect();
                let down = project(
                    &activated,
                    &op[13],
                    &op[14],
                    expert * hd,
                    hd,
                    id,
                    1,
                );
                for c in 0..hd {
                    let value =
                        bf16_round(down[c] + bf16_at(&op[15], expert * hd + c));
                    total[c] += bf16_round(value * weight);
                }
            }
        }
        for c in 0..hd {
            output[token * hd + c] =
                bf16_round(output[token * hd + c] + bf16_round(total[c]));
        }
    }
    output.into_iter().map(bf16_bits).collect()
}

/// Field offsets from the closure's three-integer reader record: called as
/// `(record, words, first)` it writes the twelve word values from `first`.
fn reader_layout(probe: &mut Probe, record: u32) -> Option<ShapeLayout> {
    let words: Vec<u8> = (0..64_u64)
        .flat_map(|index| (0x5a00 + index).to_le_bytes())
        .collect();
    let words = probe.place(&words).ok()?;
    let record_bytes = probe.place(&[0_u8; 256]).ok()?;
    probe.call(record, &[record_bytes, words, READER_FIRST])?;
    let bytes = probe.read(record_bytes, 256).ok()?;
    let mut offsets = [0_u32; 12];
    for (index, offset) in offsets.iter_mut().enumerate() {
        let value = 0x5a00 + READER_FIRST + index as u64;
        let found = if FLOAT_FIELDS.contains(&index) {
            (0..253).step_by(4).find(|&at| {
                u32::from_le_bytes([
                    bytes[at],
                    bytes[at + 1],
                    bytes[at + 2],
                    bytes[at + 3],
                ]) == value as u32
            })
        } else {
            (0..249).step_by(8).find(|&at| {
                u64::from_le_bytes([
                    bytes[at],
                    bytes[at + 1],
                    bytes[at + 2],
                    bytes[at + 3],
                    bytes[at + 4],
                    bytes[at + 5],
                    bytes[at + 6],
                    bytes[at + 7],
                ]) == value
            })
        }?;
        *offset = found as u32;
    }
    let mut sorted = offsets.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    (sorted.len() == 12).then_some(ShapeLayout(offsets))
}

/// Run `record` as `mixture(words, output, workspace, shape)` on `case`.
pub(crate) fn run_mixture(
    probe: &mut Probe,
    record: u32,
    case: &MixtureCase,
    layout: &ShapeLayout,
) -> Option<Vec<u16>> {
    let mut words = vec![0_u8; 64 * 8];
    for (index, operand) in case.operands.iter().enumerate() {
        let address = probe.place(operand).ok()?;
        words[8 * index..8 * index + 8].copy_from_slice(&address.to_le_bytes());
    }
    let words = probe.place(&words).ok()?;
    let output = probe
        .place(&vec![0_u8; 2 * case.tokens * case.hidden])
        .ok()?;
    let workspace = probe
        .place(&vec![
            0_u8;
            16384
                + 64 * case.tokens * case.hidden
                + 64 * (case.intermediate
                    + case.hidden
                    + case.experts)
        ])
        .ok()?;
    let shape = probe.place(&case.shape(layout)).ok()?;
    probe.call(record, &[words, output, workspace, shape])?;
    let bytes = probe.read(output, 2 * case.tokens * case.hidden).ok()?;
    Some(
        bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect(),
    )
}

/// The selection case: three tokens, H = I = 64, eight experts, two active,
/// up/gate pitch 2; the record's BF16 output rows equal [`reference`].
fn mixture_case(
    probe: &mut Probe,
    record: u32,
    layout: &ShapeLayout,
) -> Option<bool> {
    let case = MixtureCase::generate(
        0x6d6f_6500 + u64::from(record),
        3,
        64,
        64,
        8,
        2,
        2,
    );
    Some(run_mixture(probe, record, &case, layout)? == reference(&case))
}

/// Leaf lowering of the closure's mixture record. A stage's `moe` object
/// names `hidden`, `intermediate`, `query_width`, `experts` and `active`,
/// and optionally `tokens` (rows of one dispatch block), `pes` and
/// `clusters` ([`stage_plan`]).
#[derive(Clone, Debug, Default)]
pub struct MixtureLeaves;

/// [`find_mixtures`] of a stage's closure; the stage's worker lowering reads
/// the lead lowering's selection.
fn stage_mixtures(context: &LeafContext<'_>) -> Vec<(u32, ShapeLayout)> {
    type Found = (usize, usize, Vec<(u32, ShapeLayout)>);
    static LAST: std::sync::Mutex<Option<Found>> = std::sync::Mutex::new(None);
    let key = (context.closure.as_ptr() as usize, context.closure.len());
    if let Ok(last) = LAST.lock()
        && let Some((pointer, length, found)) = last.as_ref()
        && (*pointer, *length) == key
    {
        return found.clone();
    }
    let found =
        find_mixtures(context.image, context.polyasm_bytes, context.closure);
    if let Ok(mut last) = LAST.lock() {
        *last = Some((key.0, key.1, found.clone()));
    }
    found
}

/// The mixture geometry a stage's `moe` object names: `hidden`,
/// `intermediate`, `query_width`, `experts` and `active` come from the
/// stage, and the dispatch block (`tokens`, 128 rows), the PE group (`pes`,
/// four) and the expert clusters (`clusters`, one) take the device's
/// defaults where the stage leaves them out.
fn stage_plan(stage: &serde_json::Value) -> Result<MoePlan, String> {
    let object = stage
        .get("moe")
        .ok_or("a mixture stage carries its moe geometry")?;
    let read = |key: &str| object.get(key).and_then(|value| value.as_u64());
    let geometry = |key: &str| {
        read(key).ok_or_else(|| format!("a mixture stage names moe.{key}"))
    };
    Ok(MoePlan {
        hidden: geometry("hidden")?,
        intermediate: geometry("intermediate")?,
        query_width: geometry("query_width")?,
        experts: geometry("experts")?,
        active: geometry("active")?,
        tokens: read("tokens").unwrap_or(128),
        pes: read("pes").map_or(4, |value| value as usize),
        shard: None,
        query_split: false,
        phases: None,
        clusters: read("clusters").unwrap_or(1),
    })
}

/// The mixture records of a closure with the record layout their reader
/// writes. A candidate takes four integers, reaches the exponential, the
/// square root and FP32 products, and calls an `mxfp4_project` record
/// ([`native_mxfp4::find_projects`]); the generated case rejects a record
/// whose output differs from [`reference`]. The interpreter reads every
/// linked address row through `polytime_core::portable::decode::decode_linked`,
/// so the case runs the record whole, `Mxfp4::decode_block` included; a case
/// the interpreter stops keeps the record selected by its call structure.
pub(crate) fn find_mixtures(
    image: &polytime::RuntimeImage,
    polyasm: &[u8],
    closure: &[u32],
) -> Vec<(u32, ShapeLayout)> {
    let projects = native_mxfp4::find_projects(image, polyasm, closure);
    if projects.is_empty() {
        return Vec::new();
    }
    let shared = std::sync::Arc::new(polyasm.to_vec());
    let mut layout = None;
    for &record in closure {
        let Some(found) = signature(image, record) else {
            continue;
        };
        if found.integers != 3 || found.floats != 0 || found.returns != 0 {
            continue;
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        if run_case(&shared, CASE_LIMIT, move |probe| {
            let found = reader_layout(probe, record);
            let _ = sender.send(found);
            Some(found.is_some())
        }) {
            layout = receiver.recv().ok().flatten();
            if layout.is_some() {
                break;
            }
        }
    }
    let Some(layout) = layout else {
        return Vec::new();
    };
    let program = image.program();
    let mut found = Vec::new();
    for &record in closure {
        let Some(shape) = signature(image, record) else {
            continue;
        };
        if shape.integers != 4 || shape.floats != 0 || shape.returns != 0 {
            continue;
        }
        let opcodes = reached_opcodes(image, record);
        if !(opcodes.contains(&Opcode::Fexp32)
            && opcodes.contains(&Opcode::Fsqrt32)
            && opcodes.contains(&Opcode::Fmul32))
        {
            continue;
        }
        let Some(function) = program.function_by_record(record) else {
            continue;
        };
        let calls_project = (0..function.count).any(|index| {
            program
                .callee(polyasm_format::ir::Site { record, index })
                .is_some_and(|callee| projects.contains(&callee))
        });
        if !calls_project {
            continue;
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        let ran = run_case(&shared, CASE_LIMIT, move |probe| {
            let verdict = mixture_case(probe, record, &layout);
            let _ = sender.send(verdict);
            Some(true)
        });
        let verdict = if ran {
            receiver.recv().ok().flatten()
        } else {
            None
        };
        if verdict != Some(false) {
            found.push((record, layout));
        }
    }
    found
}

impl LeafLowering for MixtureLeaves {
    fn name(&self) -> &str {
        "MoE dispatch"
    }

    fn stage_key(&self) -> Option<&str> {
        Some("moe")
    }

    fn exchange_bytes(
        &self,
        stage: &serde_json::Value,
        chips: u32,
    ) -> Result<u64, String> {
        let plan = stage_plan(stage)?;
        let shard = Shard {
            chips: u64::from(chips),
            slice: plan.experts.div_ceil(u64::from(chips)),
            words: 0,
            area: 0,
            tag: 1,
        };
        Ok(if chips > 1 {
            shard.exchange_bytes(&plan)
        } else {
            0
        })
    }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        let mut plan = stage_plan(context.stage)?;
        plan.phases = context.phases;
        plan.shard = context.placement.map(|placement| {
            let chips = u64::from(placement.chips);
            Shard {
                chips,
                slice: plan.experts.div_ceil(chips),
                words: placement.words,
                area: placement.area,
                tag: placement.tag,
            }
        });
        // weighted_v (operand 0) split along its columns splits the output
        // projection's contraction over the chips.
        plan.query_split = plan.shard.is_some()
            && context
                .stage
                .get("chip_split")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|pairs| {
                    pairs.iter().any(|pair| {
                        pair.get(0).and_then(serde_json::Value::as_u64)
                            == Some(0)
                            && pair.get(1).and_then(serde_json::Value::as_u64)
                                == Some(1)
                    })
                });
        let mut bodies = Vec::new();
        let mut workspace_bytes = 0;
        for (record, layout) in stage_mixtures(context) {
            let task = emit_mixture(&plan, &layout, context.workspace_offset)?;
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

    fn worker(
        &self,
        context: &LeafContext<'_>,
    ) -> Result<Option<LeafBody>, String> {
        let mut plan = stage_plan(context.stage)?;
        if plan.clusters < 2 {
            return Ok(None);
        }
        plan.shard = context.placement.map(|placement| {
            let chips = u64::from(placement.chips);
            Shard {
                chips,
                slice: plan.experts.div_ceil(chips),
                words: placement.words,
                area: placement.area,
                tag: placement.tag,
            }
        });
        let Some((record, _)) = stage_mixtures(context).into_iter().next()
        else {
            return Ok(None);
        };
        Ok(Some(LeafBody {
            record,
            task: emit_worker(&plan, context.workspace_offset)?,
            native_stack_bytes: plan.stack_bytes(),
        }))
    }
}
