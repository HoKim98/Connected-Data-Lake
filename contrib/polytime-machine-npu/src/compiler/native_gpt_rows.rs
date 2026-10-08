//! Row leaves of the GPT-OSS stage closures that the structural matchers of
//! [`crate::compiler::native_codegen`] leave out: the GPT BF16 store carries a
//! NaN branch (`(bits >> 16) | 0x40`), so `matmul_bf16`, `bias_rows`,
//! `add_bf16`, `rms_norm_rows`, `transform_pairs`, `scatter_rows` and
//! `greedy_sample` keep their compiled bodies there. Each record here is
//! selected by running a generated case on the interpreter against the
//! source's values, and each body keeps the source's rounding points:
//!
//! | leaf | body |
//! |---|---|
//! | `matmul_bf16(x, w, y, rows, outputs, columns)` | embedded [`native_matmul`] body, Commit BF16 |
//! | `bias_rows(p, b, y, rows, width)` | `bf16(p + b)` |
//! | `add_bf16(a, b, y, n)` | `bf16(a + b)` |
//! | `rms_norm_rows(x, γ, y, rows, width, ε)` | column-order `Σx²`, `bf16((x·inv)·γ)` |
//! | `transform_pairs(x, c, y, pairs, groups)` | `bf16(l·a + r·b)`, `bf16(l·c + r·d)` |
//! | `scatter_rows(rows, slots, cache, count, width)` | row copies to nonnegative slots in order |
//! | `greedy_sample(words)` | first strict BF16 maximum among allowed tokens, −1 for an all-masked row |
//!
//! Operands move between HBM and three SCM buffers through the embedded
//! [`crate::compiler::native_copy`] routine; the core's Advanced SIMD unit
//! computes eight lanes a step (scalar tails, scalar `Σx²` and maximum scans).

use polyasm_format::executable::Opcode;

use crate::compiler::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::NativeDeviceTask,
    isa::{Condition, Label, RngdAssembler, Width},
    native_core::{self, three, widen},
    native_matmul::{self, MatmulArguments, MatmulPlan, MatrixOutput},
    native_moe::{
        copy, ldp_q_post, ldr_q_post, narrow, round_scalar, splat_register,
        str_q_post, vector_constants,
    },
    native_probe::{
        CASE_LIMIT, Generator, Probe, bf16_bits, bf16_value, reached_opcodes,
        run_case, signature,
    },
};
pub use crate::consts::compiler::native_gpt_rows::STACK_BYTES;
use crate::consts::compiler::native_gpt_rows::{
    BUFFER, FRAME, L_A, L_ARENA, L_B, L_C, L_EPS, L_I, L_K, L_N, L_S, L_SUMS,
    L_W, LOCALS, SQUARE_SUM_ZERO, SUM_ROWS,
};
const _: () = assert!(L_SUMS as u64 + 4 * SUM_ROWS <= LOCALS as u64);

/// The leaves of this file.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RowLeaf {
    MatmulBf16,
    BiasRows,
    AddBf16,
    RmsNormRows,
    TransformPairs,
    ScatterRows,
    GreedySample,
}

fn buffer(a: &mut RngdAssembler, dst: u8, index: u64) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, L_ARENA)?;
    if index == 0 {
        return Ok(());
    }
    a.mov_imm64(10, index * BUFFER)?;
    a.add_reg64(dst, dst, 10)
}

/// Prologue: save X19..X30, the arena base, operands `pointers` (guest
/// slots turned into PE addresses) into L_A, L_B, L_C and `values` into
/// L_N, L_W.
fn prologue(
    a: &mut RngdAssembler,
    pointers: &[u32],
    values: &[u32],
) -> Result<(), String> {
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, L_ARENA)?;
    for (&slot, local) in pointers.iter().zip([L_A, L_B, L_C]) {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 1, 20)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (&slot, local) in values.iter().zip([L_N, L_W]) {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    Ok(())
}

fn epilogue(
    a: &mut RngdAssembler,
    copy_entry: Label,
) -> Result<NativeDeviceTask, String> {
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    native_core::append_copy(a, copy_entry)?;
    Ok(NativeDeviceTask {
        bytes: std::mem::take(a).finish()?,
        required_load_alignment: 256,
    })
}

/// `bias_rows(p, b, y, rows, width)`: `y = bf16(p + b[c])` over whole rows
/// staged up to 16 KiB of FP32 at a time; status 1 for a width above 4096.
pub(crate) fn emit_bias_rows() -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let (outside, done, returned) = (a.label(), a.label(), a.label());
    prologue(&mut a, &[0, 1, 2], &[3, 4])?;
    a.load(Width::Dword, 1, 31, L_W)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(2, BUFFER / 4)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    // Bias row into buffer 1.
    buffer(&mut a, 1, 1)?;
    a.load(Width::Dword, 2, 31, L_B)?;
    a.load(Width::Dword, 3, 31, L_W)?;
    a.lsl_imm64(3, 3, 1)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    // Rows a chunk: k = 16 KiB / 4w.
    a.load(Width::Dword, 3, 31, L_W)?;
    a.lsl_imm64(3, 3, 2)?;
    a.mov_imm64(2, BUFFER)?;
    a.udiv_reg64(21, 2, 3)?; // X21 = rows per chunk
    a.store(Width::Dword, 31, 31, L_I)?;
    let next = a.label();
    a.bind(next)?;
    a.load(Width::Dword, 22, 31, L_I)?;
    a.load(Width::Dword, 2, 31, L_N)?;
    a.cmp_reg64(22, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(23, 2, 22)?;
    a.cmp_reg64(23, 21)?;
    a.csel64(23, 23, 21, Condition::Cc)?; // rows of the chunk
    a.load(Width::Dword, 4, 31, L_W)?;
    a.mul_reg64(24, 22, 4)?; // first element
    a.mul_reg64(25, 23, 4)?; // elements of the chunk
    buffer(&mut a, 1, 0)?;
    a.load(Width::Dword, 2, 31, L_A)?;
    a.lsl_imm64(3, 24, 2)?;
    a.add_reg64(2, 2, 3)?;
    a.lsl_imm64(3, 25, 2)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    vector_constants(&mut a)?;
    // Per row: eight lanes, then the scalar tail.
    buffer(&mut a, 1, 0)?;
    buffer(&mut a, 3, 2)?;
    a.mov_reg64(26, 23)?;
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_imm64(26, 0)?;
    a.b_cond(Condition::Eq, rows_done)?;
    buffer(&mut a, 2, 1)?;
    a.load(Width::Dword, 4, 31, L_W)?;
    let (lanes, tail, row_done) = (a.label(), a.label(), a.label());
    a.bind(lanes)?;
    a.cmp_imm64(4, 8)?;
    a.b_cond(Condition::Cc, tail)?;
    ldp_q_post(&mut a, 0, 1, 1);
    ldr_q_post(&mut a, 2, 2, 16);
    widen(&mut a, 4, 5, 2);
    a.emit_word(three(0x4e20_d400, 0, 0, 4));
    a.emit_word(three(0x4e20_d400, 1, 1, 5));
    narrow(&mut a, 0, 1, 6, 7);
    str_q_post(&mut a, 6, 3, 16);
    a.sub_imm64(4, 4, 8)?;
    a.b(lanes)?;
    a.bind(tail)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    a.load_fp32(0, 1, 0)?;
    a.load(Width::Half, 5, 2, 0)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(1, 5)?;
    a.fadd_s(0, 0, 1)?;
    store_bf16_scalar(&mut a, 0, 3)?;
    a.add_imm64(1, 1, 4)?;
    a.add_imm64(2, 2, 2)?;
    a.add_imm64(3, 3, 2)?;
    a.sub_imm64(4, 4, 1)?;
    a.b(tail)?;
    a.bind(row_done)?;
    a.sub_imm64(26, 26, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    a.load(Width::Dword, 1, 31, L_C)?;
    a.lsl_imm64(3, 24, 1)?;
    a.add_reg64(1, 1, 3)?;
    buffer(&mut a, 2, 2)?;
    a.lsl_imm64(3, 25, 1)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    a.add_reg64(22, 22, 23)?;
    a.store(Width::Dword, 22, 31, L_I)?;
    a.b(next)?;
    a.bind(outside)?;
    a.mov_imm64(0, 1)?;
    a.b(returned)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    epilogue(&mut a, copy_entry)
}

/// Store bf16(s{src}) at X{target} as the source rounds it (NaN keeps a
/// quiet NaN). Uses X5..X7.
fn store_bf16_scalar(
    a: &mut RngdAssembler,
    src: u8,
    target: u8,
) -> Result<(), String> {
    let (nan, stored) = (a.label(), a.label());
    a.fcmp_s(src, src)?;
    a.b_cond(Condition::Vs, nan)?;
    round_scalar(a, src)?;
    a.lsr_imm64(5, 5, 16)?;
    a.store(Width::Half, 5, target, 0)?;
    a.b(stored)?;
    a.bind(nan)?;
    a.fmov_w_from_s(5, src)?;
    a.lsr_imm64(5, 5, 16)?;
    a.mov_imm64(6, 0x40)?;
    a.orr_reg64(5, 5, 6)?;
    a.store(Width::Half, 5, target, 0)?;
    a.bind(stored)
}

/// `add_bf16(a, b, y, n)`: `y = bf16(a + b)`, 8192 elements a chunk.
pub(crate) fn emit_add_bf16() -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    prologue(&mut a, &[0, 1, 2], &[3])?;
    a.store(Width::Dword, 31, 31, L_I)?;
    let next = a.label();
    a.bind(next)?;
    a.load(Width::Dword, 22, 31, L_I)?;
    a.load(Width::Dword, 2, 31, L_N)?;
    a.cmp_reg64(22, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(23, 2, 22)?;
    a.mov_imm64(3, BUFFER / 2)?;
    a.cmp_reg64(23, 3)?;
    a.csel64(23, 23, 3, Condition::Cc)?;
    for (index, local) in [(0_u64, L_A), (1, L_B)] {
        buffer(&mut a, 1, index)?;
        a.load(Width::Dword, 2, 31, local)?;
        a.lsl_imm64(3, 22, 1)?;
        a.add_reg64(2, 2, 3)?;
        a.lsl_imm64(3, 23, 1)?;
        copy(&mut a, copy_entry, 1, 2, 3)?;
    }
    vector_constants(&mut a)?;
    buffer(&mut a, 1, 0)?;
    buffer(&mut a, 2, 1)?;
    buffer(&mut a, 3, 2)?;
    a.mov_reg64(4, 23)?;
    let (lanes, tail, finished) = (a.label(), a.label(), a.label());
    a.bind(lanes)?;
    a.cmp_imm64(4, 8)?;
    a.b_cond(Condition::Cc, tail)?;
    ldr_q_post(&mut a, 16, 1, 16);
    ldr_q_post(&mut a, 18, 2, 16);
    widen(&mut a, 0, 1, 16);
    widen(&mut a, 4, 5, 18);
    a.emit_word(three(0x4e20_d400, 0, 0, 4));
    a.emit_word(three(0x4e20_d400, 1, 1, 5));
    narrow(&mut a, 0, 1, 6, 7);
    str_q_post(&mut a, 6, 3, 16);
    a.sub_imm64(4, 4, 8)?;
    a.b(lanes)?;
    a.bind(tail)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    for (register, base) in [(0_u8, 1_u8), (1, 2)] {
        a.load(Width::Half, 5, base, 0)?;
        a.lsl_imm64(5, 5, 16)?;
        a.fmov_s_from_w(register, 5)?;
    }
    a.fadd_s(0, 0, 1)?;
    store_bf16_scalar(&mut a, 0, 3)?;
    a.add_imm64(1, 1, 2)?;
    a.add_imm64(2, 2, 2)?;
    a.add_imm64(3, 3, 2)?;
    a.sub_imm64(4, 4, 1)?;
    a.b(tail)?;
    a.bind(finished)?;
    a.load(Width::Dword, 1, 31, L_C)?;
    a.lsl_imm64(3, 22, 1)?;
    a.add_reg64(1, 1, 3)?;
    buffer(&mut a, 2, 2)?;
    a.lsl_imm64(3, 23, 1)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    a.add_reg64(22, 22, 23)?;
    a.store(Width::Dword, 22, 31, L_I)?;
    a.b(next)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    epilogue(&mut a, copy_entry)
}

/// Square sums of up to four BF16 rows, each row in its own FP32 lane and in
/// column order (`sum += x·x`, one rounding a column: a BF16 square is exact
/// in FP32, so FMLA gives the separate product and sum's value). Row r reads
/// X{pointers[r]} (advanced past the row) over X{columns} columns, a multiple
/// of eight; its sum lands in lane r of v{target}, lanes past the rows hold
/// 0. Per eight columns: the rows' 8-wide loads widen to FP32 and two 4×4
/// TRN transposes turn them into column vectors. Uses X5, v0..v16, v26..v29.
pub(crate) fn column_square_sums(
    a: &mut RngdAssembler,
    pointers: &[u8],
    columns: u8,
    target: u8,
) -> Result<(), String> {
    if pointers.is_empty() || pointers.len() > 4 {
        return Err(String::from("square-sum rows"));
    }
    let lows = [4_u8, 5, 6, 7];
    let highs = [8_u8, 9, 10, 11];
    let t = [12_u8, 13, 14, 15];
    let c = [26_u8, 27, 28, 29];
    a.emit_word(0x6f00_e400 | u32::from(SQUARE_SUM_ZERO)); // movi v16.2d, #0
    a.emit_word(0x6f00_e400 | u32::from(target));
    a.mov_reg64(5, columns)?;
    let (step, done) = (a.label(), a.label());
    a.bind(step)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, done)?;
    for (row, &pointer) in pointers.iter().enumerate() {
        a.emit_word(native_core::prefetch(pointer, 512));
        ldr_q_post(a, row as u8, pointer, 16);
    }
    for row in 0..pointers.len() {
        widen(a, lows[row], highs[row], row as u8);
    }
    let rows = pointers.len();
    for half in [&lows, &highs] {
        let v = |r: usize| if r < rows { half[r] } else { SQUARE_SUM_ZERO };
        a.emit_word(three(0x4e80_2800, t[0], v(0), v(1))); // trn1 .4s
        a.emit_word(three(0x4e80_6800, t[1], v(0), v(1))); // trn2 .4s
        a.emit_word(three(0x4e80_2800, t[2], v(2), v(3)));
        a.emit_word(three(0x4e80_6800, t[3], v(2), v(3)));
        a.emit_word(three(0x4ec0_2800, c[0], t[0], t[2])); // trn1 .2d: column 0
        a.emit_word(three(0x4ec0_2800, c[1], t[1], t[3])); // column 1
        a.emit_word(three(0x4ec0_6800, c[2], t[0], t[2])); // trn2 .2d: column 2
        a.emit_word(three(0x4ec0_6800, c[3], t[1], t[3])); // column 3
        for &column in &c {
            a.emit_word(three(0x4e20_cc00, target, column, column)); // fmla sum += x·x
        }
    }
    a.sub_imm64(5, 5, 8)?;
    a.b(step)?;
    a.bind(done)
}

/// `rms_norm_rows(x, γ, y, rows, width, ε)`; ε is the first float argument
/// at register-file byte `epsilon`. Status 1 for a width above 8192. Widths
/// of whole eight-column steps take the rows' square sums four rows at a
/// time in FP32 lanes ([`column_square_sums`]); others sum each row alone.
pub fn emit_rms_norm_rows(epsilon: u32) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let (outside, done, returned) = (a.label(), a.label(), a.label());
    prologue(&mut a, &[0, 1, 2], &[3, 4])?;
    a.load(Width::Word, 1, 19, epsilon)?;
    a.store(Width::Dword, 1, 31, L_EPS)?;
    a.load(Width::Dword, 1, 31, L_W)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(2, BUFFER / 2)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    buffer(&mut a, 1, 1)?;
    a.load(Width::Dword, 2, 31, L_B)?;
    a.load(Width::Dword, 3, 31, L_W)?;
    a.lsl_imm64(3, 3, 1)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    a.load(Width::Dword, 3, 31, L_W)?;
    a.lsl_imm64(3, 3, 1)?;
    a.mov_imm64(2, BUFFER)?;
    a.udiv_reg64(21, 2, 3)?; // rows a chunk, at most the sum table's
    a.mov_imm64(2, SUM_ROWS)?;
    a.cmp_reg64(21, 2)?;
    a.csel64(21, 21, 2, Condition::Cc)?;
    a.store(Width::Dword, 31, 31, L_I)?;
    let next = a.label();
    a.bind(next)?;
    a.load(Width::Dword, 22, 31, L_I)?;
    a.load(Width::Dword, 2, 31, L_N)?;
    a.cmp_reg64(22, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(23, 2, 22)?;
    a.cmp_reg64(23, 21)?;
    a.csel64(23, 23, 21, Condition::Cc)?;
    a.load(Width::Dword, 4, 31, L_W)?;
    a.mul_reg64(24, 22, 4)?;
    a.mul_reg64(25, 23, 4)?;
    buffer(&mut a, 1, 0)?;
    a.load(Width::Dword, 2, 31, L_A)?;
    a.lsl_imm64(3, 24, 1)?;
    a.add_reg64(2, 2, 3)?;
    a.lsl_imm64(3, 25, 1)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    // Lane sums of the chunk's rows four at a time into the sum table
    // (FP32 per row at L_SUMS) when the width takes whole eight-column steps.
    let (scalar_sums, sums_done) = (a.label(), a.label());
    a.load(Width::Dword, 4, 31, L_W)?;
    a.mov_imm64(5, 7)?;
    a.and_reg64(5, 4, 5)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, scalar_sums)?;
    a.mov_imm64(26, 0)?;
    let (group, groups_done) = (a.label(), a.label());
    a.bind(group)?;
    a.cmp_reg64(26, 23)?;
    a.b_cond(Condition::Cs, groups_done)?;
    a.sub_reg64(1, 23, 26)?;
    for rows in [4_u8, 3, 2, 1] {
        let next = a.label();
        a.cmp_imm64(1, u16::from(rows))?;
        a.b_cond(Condition::Cc, next)?;
        let pointers: Vec<u8> = (0..rows).map(|r| 6 + r).collect();
        for (r, &pointer) in pointers.iter().enumerate() {
            a.load(Width::Dword, 4, 31, L_W)?;
            a.add_imm64(2, 26, r as u16)?;
            a.mul_reg64(2, 2, 4)?;
            a.lsl_imm64(2, 2, 1)?;
            buffer(&mut a, pointer, 0)?;
            a.add_reg64(pointer, pointer, 2)?;
        }
        a.load(Width::Dword, 1, 31, L_W)?;
        column_square_sums(&mut a, &pointers, 1, 18)?;
        a.lsl_imm64(3, 26, 2)?;
        a.add_imm64(2, 31, L_SUMS as u16)?; // SP + L_SUMS
        a.add_reg64(2, 2, 3)?;
        a.emit_word(0x3d80_0052); // str q18, [x2]
        a.add_imm64(26, 26, u16::from(rows))?;
        a.b(group)?;
        a.bind(next)?;
    }
    a.bind(groups_done)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, L_K)?;
    a.b(sums_done)?;
    a.bind(scalar_sums)?;
    a.store(Width::Dword, 31, 31, L_K)?;
    a.bind(sums_done)?;
    vector_constants(&mut a)?;
    a.mov_imm64(26, 0)?;
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_reg64(26, 23)?;
    a.b_cond(Condition::Cs, rows_done)?;
    // X27 = row in buffer 0, X28 = row in buffer 2.
    a.load(Width::Dword, 4, 31, L_W)?;
    a.mul_reg64(5, 26, 4)?;
    a.lsl_imm64(5, 5, 1)?;
    buffer(&mut a, 27, 0)?;
    a.add_reg64(27, 27, 5)?;
    buffer(&mut a, 28, 2)?;
    a.add_reg64(28, 28, 5)?;
    // Σx² in column order: the lane sum, or one row alone.
    let (summed, alone) = (a.label(), a.label());
    a.load(Width::Dword, 1, 31, L_K)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, alone)?;
    a.lsl_imm64(2, 26, 2)?;
    a.add_imm64(1, 31, L_SUMS as u16)?; // SP + L_SUMS
    a.add_reg64(1, 1, 2)?;
    a.load_fp32(0, 1, 0)?;
    a.b(summed)?;
    a.bind(alone)?;
    a.mov_reg64(1, 27)?;
    a.mov_reg64(6, 4)?;
    a.emit_word(0x2f00_e400); // movi d0, #0
    let sum = a.label();
    a.bind(sum)?;
    a.load(Width::Half, 5, 1, 0)?;
    a.add_imm64(1, 1, 2)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(1, 5)?;
    a.fmul_s(1, 1, 1)?;
    a.fadd_s(0, 0, 1)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, sum)?;
    a.bind(summed)?;
    // inv = 1 / sqrt(Σ / width + ε).
    a.load(Width::Dword, 5, 31, L_W)?;
    a.emit_word(0x9e23_00a1); // ucvtf s1, x5
    a.fdiv_s(0, 0, 1)?;
    a.load(Width::Dword, 5, 31, L_EPS)?;
    a.fmov_s_from_w(1, 5)?;
    a.fadd_s(0, 0, 1)?;
    a.fsqrt_s(0, 0)?;
    a.mov_imm64(5, u64::from(1.0_f32.to_bits()))?;
    a.fmov_s_from_w(1, 5)?;
    a.fdiv_s(0, 1, 0)?;
    a.fmov_w_from_s(5, 0)?;
    splat_register(&mut a, 18, 5);
    a.mov_reg64(1, 27)?;
    buffer(&mut a, 2, 1)?;
    a.mov_reg64(3, 28)?;
    let (lanes, tail, row_done) = (a.label(), a.label(), a.label());
    a.bind(lanes)?;
    a.cmp_imm64(4, 8)?;
    a.b_cond(Condition::Cc, tail)?;
    ldr_q_post(&mut a, 16, 1, 16);
    widen(&mut a, 0, 1, 16);
    a.emit_word(three(0x6e20_dc00, 0, 0, 18));
    a.emit_word(three(0x6e20_dc00, 1, 1, 18));
    ldr_q_post(&mut a, 16, 2, 16);
    widen(&mut a, 4, 5, 16);
    a.emit_word(three(0x6e20_dc00, 0, 0, 4));
    a.emit_word(three(0x6e20_dc00, 1, 1, 5));
    narrow(&mut a, 0, 1, 6, 7);
    str_q_post(&mut a, 6, 3, 16);
    a.sub_imm64(4, 4, 8)?;
    a.b(lanes)?;
    a.bind(tail)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    a.load(Width::Half, 5, 1, 0)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(0, 5)?;
    a.emit_word(0x1e20_4241); // fmov s1, s18
    a.fmul_s(0, 0, 1)?;
    a.load(Width::Half, 5, 2, 0)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(1, 5)?;
    a.fmul_s(0, 0, 1)?;
    store_bf16_scalar(&mut a, 0, 3)?;
    a.add_imm64(1, 1, 2)?;
    a.add_imm64(2, 2, 2)?;
    a.add_imm64(3, 3, 2)?;
    a.sub_imm64(4, 4, 1)?;
    a.b(tail)?;
    a.bind(row_done)?;
    a.add_imm64(26, 26, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    a.load(Width::Dword, 1, 31, L_C)?;
    a.lsl_imm64(3, 24, 1)?;
    a.add_reg64(1, 1, 3)?;
    buffer(&mut a, 2, 2)?;
    a.lsl_imm64(3, 25, 1)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    a.add_reg64(22, 22, 23)?;
    a.store(Width::Dword, 22, 31, L_I)?;
    a.b(next)?;
    a.bind(outside)?;
    a.mov_imm64(0, 1)?;
    a.b(returned)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    epilogue(&mut a, copy_entry)
}

/// `transform_pairs(x, c, y, pairs, groups)` over one staged row: four
/// pairs a step, coefficients de-interleaved by `ld4`. Status 1 for a row
/// above 16 KiB or pairs off the multiples of four.
pub(crate) fn emit_transform_pairs() -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let (outside, done, returned) = (a.label(), a.label(), a.label());
    prologue(&mut a, &[0, 1, 2], &[3, 4])?;
    // Row elements 2·pairs·groups.
    a.load(Width::Dword, 1, 31, L_N)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(2, 3)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, outside)?;
    a.load(Width::Dword, 2, 31, L_W)?;
    a.mul_reg64(21, 1, 2)?;
    a.lsl_imm64(21, 21, 2)?; // row bytes
    a.cmp_imm64(21, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(3, BUFFER)?;
    a.cmp_reg64(21, 3)?;
    a.b_cond(Condition::Hi, outside)?;
    a.lsl_imm64(22, 1, 3)?; // coefficient bytes
    a.cmp_reg64(22, 3)?;
    a.b_cond(Condition::Hi, outside)?;
    buffer(&mut a, 1, 0)?;
    a.load(Width::Dword, 2, 31, L_A)?;
    copy(&mut a, copy_entry, 1, 2, 21)?;
    buffer(&mut a, 1, 1)?;
    a.load(Width::Dword, 2, 31, L_B)?;
    copy(&mut a, copy_entry, 1, 2, 22)?;
    vector_constants(&mut a)?;
    // X23 groups left; X24 = group's left half, X25 = its output.
    a.load(Width::Dword, 23, 31, L_W)?;
    buffer(&mut a, 24, 0)?;
    buffer(&mut a, 25, 2)?;
    a.load(Width::Dword, 26, 31, L_N)?;
    a.lsl_imm64(27, 26, 1)?; // half-row bytes
    let (group, groups_done) = (a.label(), a.label());
    a.bind(group)?;
    a.cmp_imm64(23, 0)?;
    a.b_cond(Condition::Eq, groups_done)?;
    a.mov_reg64(1, 24)?;
    a.add_reg64(2, 24, 27)?;
    buffer(&mut a, 3, 1)?;
    a.mov_reg64(4, 25)?;
    a.add_reg64(5, 25, 27)?;
    a.mov_reg64(6, 26)?;
    let pairs = a.label();
    a.bind(pairs)?;
    a.emit_word(0x0cdf_0460); // ld4 {v0.4h-v3.4h}, [x3], #32
    for (wide, half) in [(16_u8, 0_u8), (18, 1), (20, 2), (22, 3)] {
        a.emit_word(three(0x2e61_3800, wide, half, 0)); // shll a/b/c/d
    }
    a.emit_word(0x0cdf_7424 | 0); // ld1 {v4.4h}, [x1], #8
    a.emit_word(0x0cdf_7445); // ld1 {v5.4h}, [x2], #8
    a.emit_word(three(0x2e61_3800, 4, 4, 0)); // l
    a.emit_word(three(0x2e61_3800, 5, 5, 0)); // r
    a.emit_word(three(0x6e20_dc00, 0, 4, 16)); // l·a
    a.emit_word(three(0x6e20_dc00, 1, 5, 18)); // r·b
    a.emit_word(three(0x4e20_d400, 0, 0, 1));
    a.emit_word(three(0x6e20_dc00, 2, 4, 20)); // l·c
    a.emit_word(three(0x6e20_dc00, 3, 5, 22)); // r·d
    a.emit_word(three(0x4e20_d400, 1, 2, 3));
    narrow(&mut a, 0, 1, 6, 7); // v6 = [left 4 | right 4]
    a.emit_word(0x0c9f_7486); // st1 {v6.4h}, [x4], #8
    a.emit_word(0x6e08_44c6); // mov v6.d[0], v6.d[1]
    a.emit_word(0x0c9f_74a6); // st1 {v6.4h}, [x5], #8
    a.sub_imm64(6, 6, 4)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, pairs)?;
    a.lsl_imm64(1, 27, 1)?;
    a.add_reg64(24, 24, 1)?;
    a.add_reg64(25, 25, 1)?;
    a.sub_imm64(23, 23, 1)?;
    a.b(group)?;
    a.bind(groups_done)?;
    a.load(Width::Dword, 1, 31, L_C)?;
    buffer(&mut a, 2, 2)?;
    copy(&mut a, copy_entry, 1, 2, 21)?;
    a.b(done)?;
    a.bind(outside)?;
    a.mov_imm64(0, 1)?;
    a.b(returned)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    epilogue(&mut a, copy_entry)
}

/// `scatter_rows(rows, slots, cache, count, width)`: row r to slot
/// `slots[r]` for every nonnegative slot, in row order.
pub(crate) fn emit_scatter_rows() -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    prologue(&mut a, &[0, 1, 2], &[3, 4])?;
    a.store(Width::Dword, 31, 31, L_I)?;
    let next = a.label();
    a.bind(next)?;
    a.load(Width::Dword, 22, 31, L_I)?;
    a.load(Width::Dword, 2, 31, L_N)?;
    a.cmp_reg64(22, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(23, 2, 22)?;
    a.mov_imm64(3, BUFFER / 4)?;
    a.cmp_reg64(23, 3)?;
    a.csel64(23, 23, 3, Condition::Cc)?;
    buffer(&mut a, 1, 0)?;
    a.load(Width::Dword, 2, 31, L_B)?;
    a.lsl_imm64(3, 22, 2)?;
    a.add_reg64(2, 2, 3)?;
    a.lsl_imm64(3, 23, 2)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    a.load(Width::Dword, 24, 31, L_W)?;
    a.lsl_imm64(24, 24, 1)?; // row bytes
    a.mov_imm64(25, 0)?;
    let (row, rows_done, skip) = (a.label(), a.label(), a.label());
    a.bind(row)?;
    a.cmp_reg64(25, 23)?;
    a.b_cond(Condition::Cs, rows_done)?;
    buffer(&mut a, 1, 0)?;
    a.lsl_imm64(2, 25, 2)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Word, 26, 1, 0)?;
    a.mov_imm64(1, 0x8000_0000)?;
    a.and_reg64(1, 26, 1)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Ne, skip)?;
    a.mul_reg64(1, 26, 24)?;
    a.load(Width::Dword, 2, 31, L_C)?;
    a.add_reg64(1, 1, 2)?;
    a.add_reg64(2, 22, 25)?;
    a.mul_reg64(2, 2, 24)?;
    a.load(Width::Dword, 3, 31, L_A)?;
    a.add_reg64(2, 2, 3)?;
    copy(&mut a, copy_entry, 1, 2, 24)?;
    a.bind(skip)?;
    a.add_imm64(25, 25, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    a.add_reg64(22, 22, 23)?;
    a.store(Width::Dword, 22, 31, L_I)?;
    a.b(next)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    epilogue(&mut a, copy_entry)
}

/// `greedy_sample(words)`: words 0 logits [R, V], 1 indices [N], 2 mask
/// [N, V], 3 result [N], 4 N, 5 V. Per sample: logits row `indices[s]`,
/// the first allowed token, then each allowed token strictly above the
/// maximum; −1 for a row whose mask allows zero tokens.
pub(crate) fn emit_greedy_sample() -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let done = a.label();
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, L_ARENA)?;
    a.load(Width::Dword, 2, 19, 0)?;
    a.add_reg64(2, 2, 20)?;
    for (index, local, guest) in [
        (0_u32, L_A, true),
        (1, L_B, true),
        (2, L_C, true),
        (3, L_S, true),
        (4, L_N, false),
        (5, L_W, false),
    ] {
        a.load(Width::Dword, 1, 2, 8 * index)?;
        if guest {
            a.add_reg64(1, 1, 20)?;
        }
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.store(Width::Dword, 31, 31, L_I)?;
    let next = a.label();
    a.bind(next)?;
    a.load(Width::Dword, 21, 31, L_I)?;
    a.load(Width::Dword, 2, 31, L_N)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.mov_imm64(26, u64::MAX)?; // best (−1)
    a.mov_imm64(5, u64::from(f32::NEG_INFINITY.to_bits()))?;
    a.fmov_s_from_w(16, 5)?; // maximum
    a.store(Width::Dword, 31, 31, L_K)?;
    let (chunk, chunks_done) = (a.label(), a.label());
    a.bind(chunk)?;
    a.load(Width::Dword, 22, 31, L_K)?;
    a.load(Width::Dword, 2, 31, L_W)?;
    a.cmp_reg64(22, 2)?;
    a.b_cond(Condition::Cs, chunks_done)?;
    a.sub_reg64(23, 2, 22)?;
    a.mov_imm64(3, BUFFER / 2)?;
    a.cmp_reg64(23, 3)?;
    a.csel64(23, 23, 3, Condition::Cc)?;
    // Logits row indices[s] from token k.
    a.load(Width::Dword, 1, 31, L_B)?;
    a.lsl_imm64(2, 21, 2)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Word, 1, 1, 0)?;
    a.load(Width::Dword, 2, 31, L_W)?;
    a.mul_reg64(1, 1, 2)?;
    a.add_reg64(1, 1, 22)?;
    a.lsl_imm64(1, 1, 1)?;
    a.load(Width::Dword, 2, 31, L_A)?;
    a.add_reg64(2, 2, 1)?;
    buffer(&mut a, 1, 0)?;
    a.lsl_imm64(3, 23, 1)?;
    copy(&mut a, copy_entry, 1, 2, 3)?;
    a.load(Width::Dword, 1, 31, L_W)?;
    a.mul_reg64(1, 21, 1)?;
    a.add_reg64(1, 1, 22)?;
    a.load(Width::Dword, 2, 31, L_C)?;
    a.add_reg64(2, 2, 1)?;
    buffer(&mut a, 1, 1)?;
    copy(&mut a, copy_entry, 1, 2, 23)?;
    buffer(&mut a, 1, 0)?;
    buffer(&mut a, 2, 1)?;
    a.mov_imm64(4, 0)?;
    let (token, tokens_done, skip, take) =
        (a.label(), a.label(), a.label(), a.label());
    a.bind(token)?;
    a.cmp_reg64(4, 23)?;
    a.b_cond(Condition::Cs, tokens_done)?;
    a.load(Width::Byte, 5, 2, 0)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, skip)?;
    a.load(Width::Half, 5, 1, 0)?;
    a.lsl_imm64(5, 5, 16)?;
    a.fmov_s_from_w(0, 5)?;
    a.mov_imm64(6, 0x8000_0000_0000_0000)?;
    a.and_reg64(6, 26, 6)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, take)?;
    a.fcmp_s(0, 16)?;
    a.b_cond(Condition::Gt, take)?;
    a.b(skip)?;
    a.bind(take)?;
    a.emit_word(0x1e20_4010); // fmov s16, s0
    a.add_reg64(26, 22, 4)?;
    a.bind(skip)?;
    a.add_imm64(1, 1, 2)?;
    a.add_imm64(2, 2, 1)?;
    a.add_imm64(4, 4, 1)?;
    a.b(token)?;
    a.bind(tokens_done)?;
    a.add_reg64(22, 22, 23)?;
    a.store(Width::Dword, 22, 31, L_K)?;
    a.b(chunk)?;
    a.bind(chunks_done)?;
    a.load(Width::Dword, 1, 31, L_S)?;
    a.lsl_imm64(2, 21, 2)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Word, 26, 1, 0)?;
    a.add_imm64(21, 21, 1)?;
    a.store(Width::Dword, 21, 31, L_I)?;
    a.b(next)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    epilogue(&mut a, copy_entry)
}

// ---------------------------------------------------------------------------
// Selection by execution.

fn bf16_vector(
    generator: &mut Generator,
    count: usize,
    scale: f32,
) -> Vec<u16> {
    (0..count)
        .map(|_| bf16_bits(generator.unit() * scale))
        .collect()
}

fn le16(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn words16(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect()
}

/// Run one candidate on its case; `Some(true)` when the written bytes equal
/// the source's.
fn case(probe: &mut Probe, record: u32, leaf: RowLeaf) -> Option<bool> {
    let mut g = Generator::new(0x6770_7400 + u64::from(record) + leaf as u64);
    match leaf {
        RowLeaf::MatmulBf16 => {
            let (rows, outputs, columns) = (3, 5, 40);
            let x = bf16_vector(&mut g, rows * columns, 1.0);
            let w = bf16_vector(&mut g, outputs * columns, 1.0);
            let expected: Vec<u16> = (0..rows * outputs)
                .map(|at| {
                    let (r, o) = (at / outputs, at % outputs);
                    let mut sum = 0.0_f32;
                    for c in 0..columns {
                        sum += bf16_value(w[o * columns + c])
                            * bf16_value(x[r * columns + c]);
                    }
                    bf16_bits(sum)
                })
                .collect();
            let [xa, wa, ya] =
                [le16(&x), le16(&w), vec![0; 2 * rows * outputs]]
                    .map(|b| probe.place(&b));
            let (xa, wa, ya) = (xa.ok()?, wa.ok()?, ya.ok()?);
            probe.call(
                record,
                &[xa, wa, ya, rows as u64, outputs as u64, columns as u64],
            )?;
            Some(words16(&probe.read(ya, 2 * rows * outputs).ok()?) == expected)
        }
        RowLeaf::BiasRows => {
            let (rows, width) = (3, 12);
            let p: Vec<f32> =
                (0..rows * width).map(|_| g.unit() * 3.0).collect();
            let b = bf16_vector(&mut g, width, 1.0);
            let expected: Vec<u16> = (0..rows * width)
                .map(|at| bf16_bits(p[at] + bf16_value(b[at % width])))
                .collect();
            let pb: Vec<u8> = p.iter().flat_map(|v| v.to_le_bytes()).collect();
            let [pa, ba, ya] = [pb, le16(&b), vec![0; 2 * rows * width]]
                .map(|x| probe.place(&x));
            let (pa, ba, ya) = (pa.ok()?, ba.ok()?, ya.ok()?);
            probe.call(record, &[pa, ba, ya, rows as u64, width as u64])?;
            Some(words16(&probe.read(ya, 2 * rows * width).ok()?) == expected)
        }
        RowLeaf::AddBf16 => {
            let n = 21;
            let x = bf16_vector(&mut g, n, 2.0);
            let y = bf16_vector(&mut g, n, 2.0);
            let expected: Vec<u16> = (0..n)
                .map(|i| bf16_bits(bf16_value(x[i]) + bf16_value(y[i])))
                .collect();
            let [xa, ya, za] =
                [le16(&x), le16(&y), vec![0; 2 * n]].map(|b| probe.place(&b));
            let (xa, ya, za) = (xa.ok()?, ya.ok()?, za.ok()?);
            probe.call(record, &[xa, ya, za, n as u64])?;
            Some(words16(&probe.read(za, 2 * n).ok()?) == expected)
        }
        RowLeaf::RmsNormRows => {
            let (rows, width, epsilon) = (3, 20, 1e-5_f32);
            let x = bf16_vector(&mut g, rows * width, 2.0);
            let gamma = bf16_vector(&mut g, width, 1.5);
            let mut expected = Vec::new();
            for r in 0..rows {
                let mut sum = 0.0_f32;
                for c in 0..width {
                    let v = bf16_value(x[r * width + c]);
                    sum += v * v;
                }
                let inverse = 1.0 / (sum / width as f32 + epsilon).sqrt();
                for c in 0..width {
                    expected.push(bf16_bits(
                        bf16_value(x[r * width + c])
                            * inverse
                            * bf16_value(gamma[c]),
                    ));
                }
            }
            let [xa, ga, ya] =
                [le16(&x), le16(&gamma), vec![0; 2 * rows * width]]
                    .map(|b| probe.place(&b));
            let (xa, ga, ya) = (xa.ok()?, ga.ok()?, ya.ok()?);
            probe.call(
                record,
                &[
                    xa,
                    ga,
                    ya,
                    rows as u64,
                    width as u64,
                    u64::from(epsilon.to_bits()),
                ],
            )?;
            Some(words16(&probe.read(ya, 2 * rows * width).ok()?) == expected)
        }
        RowLeaf::TransformPairs => {
            let (pairs, groups) = (8, 3);
            let x = bf16_vector(&mut g, 2 * pairs * groups, 2.0);
            let c = bf16_vector(&mut g, 4 * pairs, 1.0);
            let mut expected = vec![0_u16; 2 * pairs * groups];
            for group in 0..groups {
                for p in 0..pairs {
                    let (li, ri) =
                        (group * 2 * pairs + p, group * 2 * pairs + p + pairs);
                    let (l, r) = (bf16_value(x[li]), bf16_value(x[ri]));
                    let k = |i: usize| bf16_value(c[p * 4 + i]);
                    expected[li] = bf16_bits(l * k(0) + r * k(1));
                    expected[ri] = bf16_bits(l * k(2) + r * k(3));
                }
            }
            let [xa, ca, ya] =
                [le16(&x), le16(&c), vec![0; 4 * pairs * groups]]
                    .map(|b| probe.place(&b));
            let (xa, ca, ya) = (xa.ok()?, ca.ok()?, ya.ok()?);
            probe.call(record, &[xa, ca, ya, pairs as u64, groups as u64])?;
            Some(words16(&probe.read(ya, 4 * pairs * groups).ok()?) == expected)
        }
        RowLeaf::ScatterRows => {
            let (count, width, slots) = (5, 6, 9);
            let rows = bf16_vector(&mut g, count * width, 1.0);
            let slot: Vec<i32> = vec![4, -1, 0, 7, 4];
            let mut expected = vec![0x5555_u16; slots * width];
            for (r, &s) in slot.iter().enumerate() {
                if s >= 0 {
                    let s = s as usize;
                    expected[s * width..(s + 1) * width]
                        .copy_from_slice(&rows[r * width..(r + 1) * width]);
                }
            }
            let sb: Vec<u8> =
                slot.iter().flat_map(|v| v.to_le_bytes()).collect();
            let [ra, sa, ca] =
                [le16(&rows), sb, le16(&vec![0x5555; slots * width])]
                    .map(|b| probe.place(&b));
            let (ra, sa, ca) = (ra.ok()?, sa.ok()?, ca.ok()?);
            probe.call(record, &[ra, sa, ca, count as u64, width as u64])?;
            Some(words16(&probe.read(ca, 2 * slots * width).ok()?) == expected)
        }
        RowLeaf::GreedySample => {
            let (rows, samples, vocabulary) = (3, 3, 37);
            let logits = bf16_vector(&mut g, rows * vocabulary, 4.0);
            let indices: Vec<i32> = vec![2, 0, 1];
            let mut mask: Vec<u8> = (0..samples * vocabulary)
                .map(|_| u8::from(g.below(3) != 0))
                .collect();
            for token in 0..vocabulary {
                mask[2 * vocabulary + token] = 0;
            }
            let expected: Vec<i32> = (0..samples)
                .map(|s| {
                    let row = indices[s] as usize;
                    let (mut best, mut maximum) = (-1_i32, f32::NEG_INFINITY);
                    for token in 0..vocabulary {
                        if mask[s * vocabulary + token] == 0 {
                            continue;
                        }
                        let score =
                            bf16_value(logits[row * vocabulary + token]);
                        if best < 0 || score > maximum {
                            maximum = score;
                            best = token as i32;
                        }
                    }
                    best
                })
                .collect();
            let ib: Vec<u8> =
                indices.iter().flat_map(|v| v.to_le_bytes()).collect();
            let [la, ia, ma, ra] =
                [le16(&logits), ib, mask, vec![0x77; 4 * samples]]
                    .map(|b| probe.place(&b));
            let (la, ia, ma, ra) = (la.ok()?, ia.ok()?, ma.ok()?, ra.ok()?);
            let words: Vec<u8> =
                [la, ia, ma, ra, samples as u64, vocabulary as u64]
                    .iter()
                    .flat_map(|w| w.to_le_bytes())
                    .collect();
            let wa = probe.place(&words).ok()?;
            probe.call(record, &[wa])?;
            let got: Vec<i32> = probe
                .read(ra, 4 * samples)
                .ok()?
                .chunks_exact(4)
                .map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
                .collect();
            Some(got == expected)
        }
    }
}

/// The candidates of each leaf by signature and reached arithmetic.
fn candidates(image: &polytime::RuntimeImage, record: u32) -> Vec<RowLeaf> {
    let Some(shape) = signature(image, record) else {
        return Vec::new();
    };
    if shape.returns != 0 {
        return Vec::new();
    }
    let ops = reached_opcodes(image, record);
    let has = |op: Opcode| ops.contains(&op);
    let transcendental = has(Opcode::Fexp32) || has(Opcode::Fsqrt32);
    match (shape.integers, shape.floats) {
        (6, 0)
            if has(Opcode::Fmul32)
                && has(Opcode::Fadd32)
                && !transcendental =>
        {
            vec![RowLeaf::MatmulBf16]
        }
        (5, 0) if has(Opcode::Fmul32) && !transcendental => {
            vec![RowLeaf::TransformPairs]
        }
        (5, 0) if has(Opcode::Fadd32) && !has(Opcode::Fmul32) => {
            vec![RowLeaf::BiasRows]
        }
        (5, 0) if !has(Opcode::Fadd32) && !has(Opcode::Fmul32) => {
            vec![RowLeaf::ScatterRows]
        }
        (4, 0) if has(Opcode::Fadd32) && !has(Opcode::Fmul32) => {
            vec![RowLeaf::AddBf16]
        }
        (5, 1) if has(Opcode::Fsqrt32) && !has(Opcode::Fexp32) => {
            vec![RowLeaf::RmsNormRows]
        }
        (1, 0) if !has(Opcode::Fmul32) && !has(Opcode::Fadd32) => {
            vec![RowLeaf::GreedySample]
        }
        _ => Vec::new(),
    }
}

/// The `matmul_bf16` records of an image (BF16 rows times BF16 weights
/// into BF16 outputs, one sequential FP32 sum each), each selected by its
/// case.
pub(crate) fn find_matmul_bf16(
    image: &polytime::RuntimeImage,
    polyasm: &[u8],
) -> Vec<u32> {
    let polyasm = std::sync::Arc::new(polyasm.to_vec());
    image
        .program()
        .records()
        .filter(|&record| {
            candidates(image, record).contains(&RowLeaf::MatmulBf16)
        })
        .filter(|&record| {
            run_case(&polyasm, CASE_LIMIT, move |probe| {
                case(probe, record, RowLeaf::MatmulBf16)
            })
        })
        .collect()
}

/// The row leaves of a closure, each selected by its case.
pub(crate) fn find_rows(
    image: &polytime::RuntimeImage,
    polyasm: &[u8],
    closure: &[u32],
) -> Vec<(u32, RowLeaf)> {
    let polyasm = std::sync::Arc::new(polyasm.to_vec());
    let mut found = Vec::new();
    for &record in closure {
        for leaf in candidates(image, record) {
            if run_case(&polyasm, CASE_LIMIT, move |probe| {
                case(probe, record, leaf)
            }) {
                found.push((record, leaf));
                break;
            }
        }
    }
    found
}

/// Leaf lowering of the GPT row leaves. A stage's `rows` object names
/// `columns`, the K widths the `matmul_bf16` body carries.
#[derive(Clone, Debug, Default)]
pub struct GptRowLeaves;

impl LeafLowering for GptRowLeaves {
    fn name(&self) -> &str {
        "GPT row leaves"
    }

    fn stage_key(&self) -> Option<&str> {
        Some("rows")
    }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        let columns = context.stage.get("rows").and_then(|object| object.get("columns"))
            .and_then(|value| value.as_array())
            .map(|values| values.iter().filter_map(|value| value.as_u64()).collect::<Vec<_>>())
            .filter(|values| !values.is_empty())
            .ok_or("a rows stage names the K widths of its matrix bodies (rows.columns)")?;
        let mut bodies = Vec::new();
        let mut workspace_bytes = 0;
        for (record, leaf) in
            find_rows(context.image, context.polyasm_bytes, context.closure)
        {
            let (task, stack) = match leaf {
                RowLeaf::MatmulBf16 => {
                    let plan = MatmulPlan::default();
                    workspace_bytes = workspace_bytes.max(
                        native_matmul::workspace_bytes_planned(
                            &columns,
                            MatrixOutput::Bf16,
                            plan,
                        )?,
                    );
                    (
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
                            &columns,
                            context.workspace_offset,
                            &[],
                            MatrixOutput::Bf16,
                            plan,
                        )?,
                        native_matmul::STACK_BYTES,
                    )
                }
                RowLeaf::BiasRows => (emit_bias_rows()?, STACK_BYTES),
                RowLeaf::AddBf16 => (emit_add_bf16()?, STACK_BYTES),
                RowLeaf::RmsNormRows => (
                    emit_rms_norm_rows(epsilon_slot(context.image, record))?,
                    STACK_BYTES,
                ),
                RowLeaf::TransformPairs => {
                    (emit_transform_pairs()?, STACK_BYTES)
                }
                RowLeaf::ScatterRows => (emit_scatter_rows()?, STACK_BYTES),
                RowLeaf::GreedySample => (emit_greedy_sample()?, STACK_BYTES),
            };
            bodies.push(LeafBody {
                record,
                task,
                native_stack_bytes: stack,
            });
        }
        Ok(LeafLowered {
            bodies,
            workspace_bytes,
        })
    }
}

/// Register-file byte of the first float argument: the frontend numbers
/// integer and float arguments separately, float argument 0 in floating
/// register 0.
pub(crate) fn epsilon_slot(
    _image: &polytime::RuntimeImage,
    _record: u32,
) -> u32 {
    polytime_machine_host::file::Region::Floating.offset() as u32
}
