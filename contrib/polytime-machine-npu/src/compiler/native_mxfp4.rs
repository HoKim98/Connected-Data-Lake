//! MXFP4 expert projections: the source `mxfp4_table` and `mxfp4_project`
//! leaves of the GPT-OSS stages on the RNGD vector and tensor units.
//!
//! `mxfp4_project(input, blocks, scales, table, output, outputs, columns,
//! pitch)` takes one BF16 row X[K] and `outputs` MXFP4 rows; output row `r`
//! reads physical row `r · pitch` of the code plane (K/2 bytes a row) and of
//! the exponent plane (K/32 bytes a row). The device body runs in chunks of
//! rows and, inside each chunk, in passes over every slice of the fused PE
//! group:
//!
//! 1. Tensor DMA moves each slice's code rows (one fragment a row) and the
//!    exponent span of its rows (one fragment) into slice SRAM. Every PE of
//!    the group also receives the FP4 pair table: byte `b` maps to the E4M3
//!    bytes of its low and high code (source nibble order), and the table
//!    command (opcode 11) of the supplied GPT dequantization batch loads it.
//! 2. The exponent Main fetches the bytes as Int8→Int32 lanes, keeps the low
//!    byte (Logic AND 0xff) and shifts it into the FP32 exponent field (Logic
//!    Lshift 23): each lane holds the FP32 bits of `2^(e-127)`, committed in
//!    order to slice SRAM. The register-file load (opcode 13, operands
//!    `units << 32 | SRAM`, `4 << 32 | log2(slices) << 8`, `rows << 16 |
//!    first row`) moves those words into vector register file rows 0.., as
//!    the supplied dequantization batch loads its exponent words.
//! 3. The dequantization Main fetches 32-byte code flits in the table fetch
//!    mode of the supplied batch (`+0x00 = 0x0000900042000002`); each byte
//!    becomes an E4M3 pair, the fetch widens E4M3 to FP32 (conversion 6), FMA
//!    MulF multiplies every value by its block exponent word (register-file
//!    broadcast read, two accesses a flit, four flits a block) and Commit
//!    rounds to BF16. The slice's BF16 rows return to a workspace matrix W',
//!    one fragment a row.
//! 4. W' rows carry zero columns up to a DPE width Kp (K ≤ 1024: a multiple
//!    of 16; wider K: a multiple of 128), X' likewise, and the embedded
//!    [`crate::compiler::native_matmul`] body computes Y = X' W'^T in FP32.
//!
//! Steps 1–3 form the [`emit_dequantize_vector`] callable. The projection
//! body and the expert dispatch of [`crate::compiler::native_moe`] embed
//! [`emit_dequantize`], which runs it and, for geometries outside the vector
//! form, the lead-PE core form [`emit_dequantize_core`].
//!
//! An MXFP4 value is an E2M1 code times `2^(e-127)`: two significant bits.
//! For exponents 1..=254 W' holds the source table values exactly, and Y
//! differs from the source only in the order of the FP32 sum. Calls outside
//! the device geometry take the core loop, which forms the source's FP32
//! products from the table argument and adds them in column order.

use polyasm_format::executable::Opcode;
use wasm_direct_core::math::{quantized::Mxfp4, weights::Encoding};

use crate::compiler::{
    descriptor::{LeafBody, LeafContext, LeafLowered, LeafLowering},
    device::{NativeDeviceTask, NativeGroupedBf16Gemv, sram_page_table},
    isa::{Condition, Label, MainSfrImage, RngdAssembler, TucCommand, TucOperand, Width},
    native_matmul::{self, MatmulArguments, MatmulPlan, MatrixOutput, Placement},
    native_probe::{CASE_LIMIT, Generator, Probe, bf16_bits, bf16_value, f32_bytes, f32_values,
        reached_opcodes, run_case, signature},
};

/// Values one MXFP4 block carries.
pub const BLOCK: u64 = 32;
/// FP32 entries of the source table: 256 exponents × 16 codes.
pub const TABLE_ENTRIES: usize = 256 * 16;

const SLICES: u64 = 64;
const MAX_PES: usize = 4;
const SLICE_WINDOW: u64 = 0x1000_0000;
const SLICE_STRIDE: u64 = 0x40_0000;
const HBM_FLOOR: u64 = 0x1_0000_0000;
const EMPTY_SLOT: u64 = 0xffff_ffff;
/// Slice SRAM areas: pair table, exponent span, exponent words, code rows,
/// BF16 rows.
pub(crate) const TABLE_SRAM: u64 = 0x6000;
pub(crate) const SCALE_SRAM: u64 = 0x8000;
pub(crate) const SCALE_BYTES: u64 = 0x2000;
pub(crate) const WORD_SRAM: u64 = 0xa000;
pub(crate) const CODE_SRAM: u64 = 0x1_0000;
pub(crate) const CODE_BYTES: u64 = 0x1_0000;
pub(crate) const ROW_SRAM: u64 = 0x2_0000;
pub(crate) const ROW_BYTES: u64 = 0x2_0000;
/// Exponent words a pass loads into the vector register file: 192 rows of
/// eight 32-bit words from row 0, as the supplied dequantization keeps
/// 96-row loads within rows 64..255.
pub(crate) const VRF_WORDS: u64 = 1536;
/// Widest fragment of one tensor DMA axis-0 run.
pub(crate) const FRAGMENT_BYTES: u64 = 0x2000;
/// Table command operands of the supplied dequantization batch: the pair
/// table sits at slice SRAM `TABLE_SRAM`, eight bytes in each slice.
pub(crate) const TABLE_OPERANDS: [u64; 2] = [0x0024_0000_0800_6000, 0x0408_0008_0200_9000];
/// Fetch mode word of the supplied dequantization Main.
const TABLE_FETCH_MODE: u64 = 0x0000_9000_4200_0002;

// Dequantization frame: X19..X30 at 0..96, then the locals. Addresses held
// here are PE addresses (guest offset plus X20).
const L_BLOCKS: u32 = 96;
const L_SCALES: u32 = 104;
const L_N: u32 = 112;
const L_K: u32 = 120;
const L_PITCH: u32 = 128;
const L_W: u32 = 136;
const L_KP: u32 = 144;
const L_KP2: u32 = 152;
const L_RB: u32 = 160;
const L_B: u32 = 168;
const L_ROW: u32 = 176;
const L_LEFT: u32 = 184;
const L_R: u32 = 192;
const L_S: u32 = 200;
const L_WINDOW: u32 = 208;
const L_REGION: u32 = 216;
const L_RMAX: u32 = 224;
const L_SPAN: u32 = 232;
const SL_CODES: u32 = 256;
const SL_SCALES: u32 = 288;
const SL_OUT: u32 = 320;
const SL_TABLE: u32 = 352;
const SL_PAD: u32 = 384;
const OP_PAGE: u32 = 392;
const OP_VRF_SOURCE: u32 = 400;
const OP_VRF_ROWS: u32 = 408;
const OP_SCALE_MAIN: u32 = 432;
const OP_DEQUANT_MAIN: u32 = 440;
const LOCALS: u32 = 448;
// Region (256-byte aligned) offsets.
const R_CODES: u64 = 0;
const R_SCALES: u64 = 4 * 256;
const R_OUT: u64 = 8 * 256;
const R_TABLE: u64 = 12 * 256;
const R_PAD: u64 = 16 * 256;
const R_MAIN: u64 = 17 * 256;
const MAIN_STEP: u64 = 1344;
const R_SUB: u64 = R_MAIN + 2 * MAIN_STEP;
const R_ZERO: u64 = R_SUB + 512;
const REGION_BYTES: u32 = (R_ZERO + 256) as u32;
const FRAME: u32 = LOCALS + 256 + REGION_BYTES;
/// Native stack of the dequantization callable (either form and the
/// dispatch frame).
pub const DEQUANTIZE_STACK_BYTES: usize = 16
    + if (FRAME as usize) > CORE_FRAME as usize { FRAME as usize } else { CORE_FRAME as usize };

// Core dequantization frame: X19..X30 at 0, the locals, then the staged
// code and exponent rows and the BF16 rows of one batch.
const C_BLOCKS: u32 = 96;
const C_SCALES: u32 = 104;
const C_N: u32 = 112;
const C_K: u32 = 120;
const C_PITCH: u32 = 128;
const C_W: u32 = 136;
const C_KP2: u32 = 144;
const C_RB: u32 = 152;
const C_B: u32 = 160;
const C_ROW: u32 = 168;
const C_ROWS: u32 = 176;
/// Rows of one staged batch and the widest K the frame stages.
const CORE_ROWS: u64 = 8;
const CORE_MAX_K: u64 = 3072;
/// v16..v29 of the caller, saved for the call.
const C_VECTORS: u32 = 192;
const C_CODES: u32 = 512;
const C_EXPONENTS: u32 = C_CODES + (CORE_ROWS * CORE_MAX_K / 2) as u32;
const C_OUT: u32 = C_EXPONENTS + (CORE_ROWS * CORE_MAX_K / 32) as u32;
const CORE_FRAME: u32 = C_OUT + (CORE_ROWS * (CORE_MAX_K + 128) * 2) as u32;

// Projection frame.
const P_INPUT: u32 = 96;
const P_BLOCKS: u32 = 104;
const P_SCALES: u32 = 112;
const P_TABLE: u32 = 120;
const P_OUTPUT: u32 = 128;
const P_N: u32 = 136;
const P_K: u32 = 144;
const P_PITCH: u32 = 152;
const P_KP: u32 = 160;
const P_CHUNK0: u32 = 168;
const P_CHUNK_ROWS: u32 = 176;
const P_OUT_GUEST: u32 = 184;
const P_BLOCKS_GUEST: u32 = 192;
const P_SCALES_GUEST: u32 = 200;
/// Register file of the embedded matrix call: X', W', Y, M, N, Kp.
const RF: u32 = 208;
/// Register file of the embedded dequantization call.
const DQ: u32 = 256;
const PROJECT_FRAME: u32 = 320;
const TABLE_FRAME: u32 = 112;

/// Register-file slots of the dequantization callable: code plane, exponent
/// plane, rows N, columns K, row pitch, W' and its row width Kp. Plane and
/// W' entries are guest offsets.
pub const DEQUANTIZE_SLOTS: usize = 7;


/// Integer register slots of `mxfp4_project`.
#[derive(Clone, Copy, Debug)]
pub struct ProjectArguments {
    pub input: u32,
    pub blocks: u32,
    pub scales: u32,
    pub table: u32,
    pub output: u32,
    pub outputs: u32,
    pub columns: u32,
    pub pitch: u32,
}

impl ProjectArguments {
    /// The source parameter order.
    pub const SOURCE: Self = Self { input: 0, blocks: 1, scales: 2, table: 3, output: 4,
        outputs: 5, columns: 6, pitch: 7 };
}

/// Compile-time geometry of the device body.
#[derive(Clone, Debug)]
pub struct ProjectPlan {
    /// Source K widths the matrix body carries forms for.
    pub columns: Vec<u64>,
    /// W' rows of one chunk, a multiple of four.
    pub chunk_rows: u64,
    pub pes: usize,
}

impl Default for ProjectPlan {
    fn default() -> Self { Self { columns: Vec::new(), chunk_rows: 3072, pes: MAX_PES } }
}

/// DPE width of a source K: whole 16-column units up to 1024, whole
/// 128-column K-group units above.
pub fn padded_columns(columns: u64) -> u64 {
    if columns <= 1024 { columns.next_multiple_of(16) } else { columns.next_multiple_of(128) }
}

fn round256(bytes: u64) -> u64 { bytes.next_multiple_of(256) }

impl ProjectPlan {
    fn widest(&self) -> u64 {
        self.columns.iter().map(|&columns| padded_columns(columns)).max().unwrap_or(0)
    }
    fn matmul_plan(&self) -> MatmulPlan {
        MatmulPlan { placement: Placement { fused_pes: self.pes as u8 }, ..MatmulPlan::default() }
    }
    fn widths(&self) -> Vec<u64> {
        let mut widths = self.columns.iter().map(|&columns| padded_columns(columns))
            .collect::<Vec<_>>();
        widths.sort_unstable();
        widths.dedup();
        widths
    }
    /// Workspace: X', the W' chunk, the matrix body's own workspace.
    pub fn workspace_bytes(&self) -> Result<u64, String> {
        let widest = self.widest();
        Ok(round256(2 * widest) + round256(self.chunk_rows * 2 * widest)
            + round256(native_matmul::workspace_bytes_planned(&self.widths(), MatrixOutput::F32,
                self.matmul_plan())?))
    }
    pub fn stack_bytes(&self) -> usize {
        PROJECT_FRAME as usize + native_matmul::STACK_BYTES.max(DEQUANTIZE_STACK_BYTES)
            .max(crate::compiler::native_copy::STACK_BYTES) + 64
    }
}

/// E4M3 byte of one E2M1 code: magnitudes 0, 0.5, 1, 1.5, 2, 3, 4, 6.
pub fn e4m3(code: u8) -> u8 {
    const MAGNITUDE: [u8; 8] = [0x00, 0x30, 0x38, 0x3c, 0x40, 0x44, 0x48, 0x4c];
    MAGNITUDE[usize::from(code & 7)] | ((code & 8) << 4)
}

/// The FP4 pair table: entry `b` holds the E4M3 bytes of the low and the
/// high code of packed byte `b`, in that byte order; the table fetch emits
/// the entry's bytes in order, so the low code comes first as in the source.
pub fn pair_table() -> [u8; 512] {
    let mut table = [0_u8; 512];
    for byte in 0..256_usize {
        table[2 * byte] = e4m3((byte & 15) as u8);
        table[2 * byte + 1] = e4m3((byte >> 4) as u8);
    }
    table
}

/// The source table: `table[e · 16 + code]` through the published decoder.
pub fn source_table() -> Result<Vec<u8>, String> {
    let mut bytes = Vec::with_capacity(TABLE_ENTRIES * 4);
    let mut block = [0_u8; 17];
    block[1..9].copy_from_slice(&[0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe]);
    let mut values = [0.0_f32; 32];
    for exponent in 0..256 {
        block[0] = exponent as u8;
        if Mxfp4.decode_block(&block, &mut values).is_none() { values = [f32::NAN; 32]; }
        for value in &values[..16] { bytes.extend_from_slice(&value.to_le_bytes()); }
    }
    Ok(bytes)
}

fn vector_main() -> Result<MainSfrImage, String> {
    let mut m = MainSfrImage::zeroed();
    for offset in 0x10..0x18 { m.set_u8(offset, 0xff)?; }
    for axis in 0..8 {
        m.set_u16(0x20 + axis * 2, 1)?;
        m.set_u16(0x110 + axis * 2, 1)?;
    }
    m.set_u8(0x59, 8)?;
    m.set_u8(0x5c, 1)?;
    m.set_u8(0x80, 10)?;
    // IO ← VAU, Arithmetic ← DataPath; every VAU stage passes through.
    m.set_u16(0x160, 0x1005)?;
    m.set_u8(0x164, 0xff)?;
    m.set_u32(0x1c8, 0x0005_0000)?;
    m.set_u32(0x250, 0x0060_0000)?;
    m.set_u32(0x2d0, 0x0005_0000)?;
    m.set_u32(0x338, 0x0060_0000)?;
    m.set_u32(0x3f8, 0x4000)?;
    m.set_u8(0x3f2, 1)?;
    m.set_u8(0x3f3, 1)?;
    Ok(m)
}

/// Exponent Main: u8 exponents at `SCALE_SRAM` to FP32 `2^(e-127)` words,
/// committed in order to `WORD_SRAM`. A pass patches the fetch flit and
/// commit packet counts (`+0x20`, `+0x50`, `+0x110`).
pub fn scale_main() -> Result<MainSfrImage, String> {
    let mut m = vector_main()?;
    m.set_u32(0x0c, 0x0004_0080)?; // Int8ToInt32
    m.set_u32(0x18, SCALE_SRAM as u32)?;
    m.set_u8(0x1c, 8)?;
    m.set_i32(0x30, 8)?;
    m.set_u16(0x54, 4)?;
    m.set_u32(0x108, WORD_SRAM as u32)?;
    m.set_u8(0x10c, 32)?;
    m.set_u8(0x10d, 32)?;
    m.set_i32(0x120, 32)?;
    for offset in 0x140..0x160 { m.set_u8(offset, 0xff)?; }
    // Logic route nibble i names the source of unit i (value u + 1 for unit
    // u, 6 for ClusterIo): AND (unit 0) ← ClusterIo, Lshift (unit 3) ← AND,
    // ClusterIo ← Lshift.
    m.set_u32(0x250, 0x0040_1006)?;
    m.set_u32(0x258, 0xf000_0101)?;
    m.set_u32(0x260, 0xff)?;
    m.set_u32(0x2a0, 0xf000_0101)?;
    m.set_u32(0x2a8, 23)?;
    Ok(m)
}

/// Dequantization Main: code flits at `CODE_SRAM` to BF16 rows at
/// `ROW_SRAM`. A pass patches the flit and packet counts and the scale
/// indexer (`+0x20`, `+0x50`, `+0x110`, `+0x46c..+0x47f`).
pub fn dequant_main() -> Result<MainSfrImage, String> {
    let mut m = vector_main()?;
    m.set_u32(0x00, TABLE_FETCH_MODE as u32)?;
    m.set_u32(0x04, (TABLE_FETCH_MODE >> 32) as u32)?;
    m.set_u32(0x0c, 0x0006_0080)?; // Float8e4m3ToFloat32
    m.set_u32(0x18, CODE_SRAM as u32)?;
    m.set_u8(0x1c, 32)?;
    m.set_i32(0x30, 32)?;
    m.set_u16(0x54, 4)?;
    m.set_u32(0x108, ROW_SRAM as u32)?;
    m.set_u8(0x10c, 16)?;
    m.set_u8(0x10d, 16)?;
    m.set_i32(0x120, 16)?;
    for offset in 0x140..0x160 { m.set_u8(offset, 0xff)?; }
    m.set_u16(0x1c2, 0x0016)?;
    // FP: ClusterIo → FMA → ClusterIo; MulF by the register-file operand.
    m.set_u32(0x338, 0x0010_0006)?;
    m.set_u32(0x340, 0x0001_0003)?;
    m.set_u32(0x344, 0x00f0_0000)?;
    m.set_u8(0x448, 0x0a)?; // reader 0: FpFma
    m.set_u8(0x450, 0x25)?; // broadcast read, access unit 2
    for axis in 0..8 { m.set_u16(0x468 + axis * 2, 1)?; }
    m.set_u16(0x468, 2)?;
    m.set_u16(0x46a, 4)?;
    m.set_u16(0x47c, 4)?;
    Ok(m)
}

/// X{dst} = region base + offset. Uses X10.
fn region(a: &mut RngdAssembler, dst: u8, offset: u64) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, L_REGION)?;
    if offset == 0 { return Ok(()); }
    a.mov_imm64(10, offset)?;
    a.add_reg64(dst, dst, 10)
}

/// Clean [X{address}, X{address} + bytes) to the point of coherency. Uses X8..X11.
fn clean(a: &mut RngdAssembler, address: u8, bytes: u64) -> Result<(), String> {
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

/// Zero the 256-byte descriptor at X22.
fn clear(a: &mut RngdAssembler) -> Result<(), String> {
    for offset in (0..256).step_by(8) { a.store(Width::Dword, 31, 22, offset)?; }
    Ok(())
}

/// Descriptor axis `axis`: limit X{limit} on both sides, source stride
/// X{source}, destination stride X{destination}.
fn axis(a: &mut RngdAssembler, axis: u32, limit: u8, source: u8, destination: u8)
    -> Result<(), String> {
    a.store(Width::Half, limit, 22, 0x20 + 2 * axis)?;
    a.store(Width::Half, limit, 22, 0x50 + 2 * axis)?;
    a.store(Width::Word, source, 22, 0x30 + 4 * axis)?;
    a.store(Width::Word, destination, 22, 0x60 + 4 * axis)
}

/// Remaining descriptor axes from `first` hold limit one.
fn unit_axes(a: &mut RngdAssembler, first: u32) -> Result<(), String> {
    a.mov_imm64(7, 1)?;
    for index in first..8 {
        a.store(Width::Half, 7, 22, 0x20 + 2 * index)?;
        a.store(Width::Half, 7, 22, 0x50 + 2 * index)?;
    }
    Ok(())
}

/// Globalize a lead-local address for fused PE `pe`.
fn globalize(a: &mut RngdAssembler, register: u8, pe: usize) -> Result<(), String> {
    if pe == 0 { return Ok(()); }
    a.load(Width::Dword, 10, 31, L_WINDOW)?;
    a.add_reg64(register, register, 10)
}

/// Clean the descriptor at X22 and record it in slot table `table` for PE `pe`.
fn publish(a: &mut RngdAssembler, table: u32, pe: usize) -> Result<(), String> {
    clean(a, 22, 256)?;
    a.mov_reg64(1, 22)?;
    globalize(a, 1, pe)?;
    a.store(Width::Dword, 1, 31, table + 8 * pe as u32)
}

fn empty_slot(a: &mut RngdAssembler, table: u32, pe: usize) -> Result<(), String> {
    a.mov_imm64(1, EMPTY_SLOT)?;
    a.store(Width::Dword, 1, 31, table + 8 * pe as u32)
}

/// X{dst} = slices of PE `pe` this pass: clamp(S − 64·pe, 0, 64). Uses X1.
fn pe_slices(a: &mut RngdAssembler, dst: u8, pe: usize) -> Result<(), String> {
    let (zero, done) = (a.label(), a.label());
    a.load(Width::Dword, dst, 31, L_S)?;
    a.mov_imm64(1, SLICES * pe as u64)?;
    a.cmp_reg64(dst, 1)?;
    a.b_cond(Condition::Ls, zero)?;
    a.sub_reg64(dst, dst, 1)?;
    a.mov_imm64(1, SLICES)?;
    a.cmp_reg64(dst, 1)?;
    a.csel64(dst, dst, 1, Condition::Cc)?;
    a.b(done)?;
    a.bind(zero)?;
    a.mov_imm64(dst, 0)?;
    a.bind(done)
}

/// The pass descriptors of PE `pe` (X5 = its slice count, nonzero). Each
/// row moves as one fragment: a code row (K/2 bytes), a slice's exponent
/// span, a BF16 row (2K bytes).
fn pass_descriptors(a: &mut RngdAssembler, pe: usize) -> Result<(), String> {
    // X6 = first row of the PE: ROW + 64·pe·R.
    a.load(Width::Dword, 6, 31, L_ROW)?;
    if pe > 0 {
        a.load(Width::Dword, 2, 31, L_R)?;
        a.mov_imm64(3, SLICES * pe as u64)?;
        a.mul_reg64(2, 2, 3)?;
        a.add_reg64(6, 6, 2)?;
    }
    // Codes: [1, R, S], fragments of RB bytes.
    region(a, 22, R_CODES + 256 * pe as u64)?;
    clear(a)?;
    a.load(Width::Dword, 2, 31, L_PITCH)?;
    a.load(Width::Dword, 3, 31, L_RB)?;
    a.mul_reg64(4, 2, 3)?; // pitch · RB
    a.mul_reg64(1, 6, 4)?;
    a.load(Width::Dword, 2, 31, L_BLOCKS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.mov_imm64(1, SLICE_WINDOW + CODE_SRAM)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    axis(a, 0, 2, 3, 3)?;
    a.load(Width::Dword, 2, 31, L_R)?;
    axis(a, 1, 2, 4, 3)?;
    a.mul_reg64(4, 4, 2)?; // R · pitch · RB
    a.mov_imm64(3, SLICE_STRIDE)?;
    axis(a, 2, 5, 4, 3)?;
    unit_axes(a, 3)?;
    publish(a, SL_CODES, pe)?;
    // Exponents: [1, S], fragments of SPAN bytes.
    region(a, 22, R_SCALES + 256 * pe as u64)?;
    clear(a)?;
    a.load(Width::Dword, 2, 31, L_PITCH)?;
    a.load(Width::Dword, 3, 31, L_B)?;
    a.mul_reg64(4, 2, 3)?; // pitch · B
    a.mul_reg64(1, 6, 4)?;
    a.load(Width::Dword, 2, 31, L_SCALES)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.mov_imm64(1, SLICE_WINDOW + SCALE_SRAM)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    a.load(Width::Dword, 7, 31, L_SPAN)?;
    axis(a, 0, 2, 7, 7)?;
    a.load(Width::Dword, 2, 31, L_R)?;
    a.mul_reg64(4, 4, 2)?; // R · pitch · B
    a.mov_imm64(3, SLICE_STRIDE)?;
    axis(a, 1, 5, 4, 3)?;
    unit_axes(a, 2)?;
    publish(a, SL_SCALES, pe)?;
    // BF16 rows: slices → W' rows (ROW + 64·pe·R), fragments of 2K bytes.
    region(a, 22, R_OUT + 256 * pe as u64)?;
    clear(a)?;
    a.mov_imm64(1, SLICE_WINDOW + ROW_SRAM)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.load(Width::Dword, 3, 31, L_KP2)?;
    a.mul_reg64(1, 6, 3)?;
    a.load(Width::Dword, 2, 31, L_W)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    a.load(Width::Dword, 4, 31, L_K)?;
    a.lsl_imm64(4, 4, 1)?;
    axis(a, 0, 2, 4, 4)?;
    a.load(Width::Dword, 2, 31, L_R)?;
    axis(a, 1, 2, 4, 3)?;
    a.mul_reg64(3, 3, 2)?; // R · Kp · 2
    a.mov_imm64(4, SLICE_STRIDE)?;
    axis(a, 2, 5, 4, 3)?;
    unit_axes(a, 3)?;
    publish(a, SL_OUT, pe)
}


/// Table descriptor of PE `pe`: 512 pair-table bytes, eight to a slice.
fn table_descriptor(a: &mut RngdAssembler, table: Label, pe: usize) -> Result<(), String> {
    region(a, 22, R_TABLE + 256 * pe as u64)?;
    clear(a)?;
    a.adr(1, table)?;
    globalize(a, 1, pe)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.mov_imm64(1, SLICE_WINDOW + TABLE_SRAM)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    a.mov_imm64(7, 8)?;
    axis(a, 0, 2, 7, 7)?;
    a.mov_imm64(2, SLICES)?;
    a.mov_imm64(3, SLICE_STRIDE)?;
    axis(a, 1, 2, 7, 3)?;
    unit_axes(a, 2)?;
    publish(a, SL_TABLE, pe)
}

/// Patch the Main copies and the register-file load operands for this pass.
fn patch_pass(a: &mut RngdAssembler) -> Result<(), String> {
    region(a, 23, R_MAIN)?;
    // Exponent Main: SPAN/8 flits in, SPAN/8 word packets out.
    a.load(Width::Dword, 1, 31, L_SPAN)?;
    a.lsr_imm64(1, 1, 3)?;
    a.store(Width::Half, 1, 23, 0x20)?;
    a.store(Width::Word, 1, 23, 0x50)?;
    a.store(Width::Half, 1, 23, 0x110)?;
    // Register-file load: ⌈SPAN/64⌉ units of 256 bytes from WORD_SRAM into
    // rows 0.., eight rows a unit.
    a.load(Width::Dword, 1, 31, L_SPAN)?;
    a.add_imm64(1, 1, 63)?;
    a.lsr_imm64(1, 1, 6)?;
    a.lsl_imm64(2, 1, 32)?;
    a.mov_imm64(3, WORD_SRAM)?;
    a.orr_reg64(2, 2, 3)?;
    a.store(Width::Dword, 2, 31, OP_VRF_SOURCE)?;
    a.lsl_imm64(2, 1, 19)?; // 8 · units rows << 16
    a.store(Width::Dword, 2, 31, OP_VRF_ROWS)?;
    // Dequantization Main: F = R·K/64 code flits, 8F FP32 flits and packets.
    a.mov_imm64(2, MAIN_STEP)?;
    a.add_reg64(23, 23, 2)?;
    a.load(Width::Dword, 1, 31, L_R)?;
    a.load(Width::Dword, 2, 31, L_K)?;
    a.mul_reg64(2, 1, 2)?;
    a.lsr_imm64(2, 2, 6)?;
    a.store(Width::Half, 2, 23, 0x20)?;
    a.lsl_imm64(3, 2, 3)?;
    a.store(Width::Word, 3, 23, 0x50)?;
    a.store(Width::Half, 3, 23, 0x110)?;
    // Scale indexer: [2, 4, B, R], strides [0, 0, 4, pitch·B·4].
    a.load(Width::Dword, 3, 31, L_B)?;
    a.store(Width::Half, 3, 23, 0x46c)?;
    a.store(Width::Half, 1, 23, 0x46e)?;
    a.load(Width::Dword, 2, 31, L_PITCH)?;
    a.mul_reg64(3, 3, 2)?;
    a.lsl_imm64(3, 3, 2)?;
    a.store(Width::Half, 3, 23, 0x47e)?;
    region(a, 23, R_MAIN)?;
    clean(a, 23, 2 * MAIN_STEP + 256)
}


/// BF16 bits of the 16 E2M1 codes (sign bit 3).
const E2M1_BF16: [u16; 16] = [0x0000, 0x3f00, 0x3f80, 0x3fc0, 0x4000, 0x4040, 0x4080, 0x40c0,
    0x8000, 0xbf00, 0xbf80, 0xbfc0, 0xc000, 0xc040, 0xc080, 0xc0c0];

/// X{dst} = SP + `offset`. Uses X{scratch}.
fn frame_address(a: &mut RngdAssembler, dst: u8, offset: u32, scratch: u8) -> Result<(), String> {
    a.add_imm64(dst, 31, 0)?;
    a.mov_imm64(scratch, u64::from(offset))?;
    a.add_reg64(dst, dst, scratch)
}

/// `base | m << 16 | n << 5 | d` of a three-register Advanced SIMD form.
fn simd(base: u32, d: u8, n: u8, m: u8) -> u32 {
    base | (u32::from(m) << 16) | (u32::from(n) << 5) | u32::from(d)
}

/// The dequantization callable: [`emit_dequantize_vector`], and for a
/// geometry outside the vector form (its status 1) [`emit_dequantize_core`]
/// over the same slots. Status X0 as the form that ran.
pub fn emit_dequantize(pes: usize) -> Result<NativeDeviceTask, String> {
    let (vector, core) = (emit_dequantize_vector(pes)?, emit_dequantize_core(pes)?);
    let mut a = RngdAssembler::new();
    let (vector_entry, core_entry, done) = (a.label(), a.label(), a.label());
    a.reserve_stack(16)?;
    a.store(Width::Dword, 30, 31, 0)?;
    a.bl(vector_entry)?;
    a.cmp_imm64(0, 1)?;
    a.b_cond(Condition::Ne, done)?;
    a.bl(core_entry)?;
    a.bind(done)?;
    a.load(Width::Dword, 30, 31, 0)?;
    a.release_stack(16)?;
    a.ret(30)?;
    append_callable(&mut a, vector_entry, &vector)?;
    append_callable(&mut a, core_entry, &core)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// The dequantization callable on the lead PE's Advanced SIMD unit, with the
/// slot contract of [`emit_dequantize_vector`]. The embedded copy routine stages
/// [`CORE_ROWS`] rows of codes and exponents into the frame; each 16-byte code
/// run splits into its 32 nibbles in source order (low nibble first). Each
/// block adds its exponent `e − 127` to the BF16 exponent field of the
/// nonzero entries of the 16-code table, and two TBL lookups into that
/// table's low and high bytes give the exact values `E2M1 · 2^(e−127)` for
/// normal results. The copy routine moves
/// the BF16 rows of Kp columns (zero past K) to W'. Status X0: 0 done, 1 a
/// geometry outside the form (K off the multiples of 32 or above
/// [`CORE_MAX_K`], Kp − K outside 0..=128 or off the multiples of 8).
pub fn emit_dequantize_core(pes: usize) -> Result<NativeDeviceTask, String> {
    if pes == 0 || pes > MAX_PES { return Err(String::from("MXFP4 dequantization PE count")); }
    let mut a = RngdAssembler::new();
    let (skip, outside, finished, returned, copy_entry) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    a.b(skip)?;
    let mut constants = E2M1_BF16.iter().flat_map(|bits| bits.to_le_bytes()).collect::<Vec<u8>>();
    constants.extend_from_slice(&[0x0f; 16]);
    // Lanes of nonzero magnitude among codes 0..7 (and 8..15).
    constants.extend_from_slice(&[0x00, 0x00]);
    constants.extend_from_slice(&[0xff, 0xff].repeat(7));
    let constant_data = a.append_data_aligned(&constants, 16)?;
    a.bind(skip)?;
    a.reserve_stack(CORE_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (index, register) in (16..=29_u8).enumerate() {
        // str qR, [sp, #C_VECTORS + 16·index]
        a.emit_word(0x3d80_0000 | (((C_VECTORS + 16 * index as u32) / 16) << 10) | (31 << 5)
            | u32::from(register));
    }
    for (slot, local, guest) in [(0_u32, C_BLOCKS, true), (1, C_SCALES, true), (2, C_N, false),
        (3, C_K, false), (4, C_PITCH, false), (5, C_W, true)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        if guest { a.add_reg64(1, 20, 1)?; }
        a.store(Width::Dword, 1, 31, local)?;
    }
    // Geometry: K a multiple of 32 up to CORE_MAX_K, 0 ≤ Kp − K ≤ 128 in
    // steps of 8, a nonzero pitch.
    a.load(Width::Dword, 1, 31, C_N)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.load(Width::Dword, 1, 31, C_PITCH)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, outside)?;
    a.load(Width::Dword, 1, 31, C_K)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, outside)?;
    a.mov_imm64(2, CORE_MAX_K)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    a.mov_imm64(2, 31)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, outside)?;
    a.load(Width::Dword, 3, 19, 6 * 8)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cc, outside)?;
    a.sub_reg64(2, 3, 1)?;
    a.cmp_imm64(2, 128)?;
    a.b_cond(Condition::Hi, outside)?;
    a.mov_imm64(4, 7)?;
    a.and_reg64(4, 2, 4)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, outside)?;
    a.lsl_imm64(3, 3, 1)?;
    a.store(Width::Dword, 3, 31, C_KP2)?;
    a.lsr_imm64(2, 1, 1)?;
    a.store(Width::Dword, 2, 31, C_RB)?;
    a.lsr_imm64(2, 1, 5)?;
    a.store(Width::Dword, 2, 31, C_B)?;
    // Zero the pad columns K..Kp of every staged BF16 row once.
    a.mov_imm64(21, 0)?;
    let (pad_row, pad_done) = (a.label(), a.label());
    a.bind(pad_row)?;
    a.cmp_imm64(21, CORE_ROWS as u16)?;
    a.b_cond(Condition::Cs, pad_done)?;
    a.load(Width::Dword, 2, 31, C_KP2)?;
    a.mul_reg64(2, 2, 21)?;
    a.load(Width::Dword, 3, 31, C_K)?;
    a.lsl_imm64(3, 3, 1)?;
    a.add_reg64(2, 2, 3)?;
    frame_address(&mut a, 5, C_OUT, 6)?;
    a.add_reg64(2, 2, 5)?;
    a.load(Width::Dword, 4, 31, C_KP2)?;
    a.sub_reg64(4, 4, 3)?; // pad bytes
    let (pad_word, pad_row_done) = (a.label(), a.label());
    a.bind(pad_word)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, pad_row_done)?;
    a.store(Width::Dword, 31, 2, 0)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(4, 4, 8)?;
    a.b(pad_word)?;
    a.bind(pad_row_done)?;
    a.add_imm64(21, 21, 1)?;
    a.b(pad_row)?;
    a.bind(pad_done)?;
    // Constants: v17/v18 the BF16 bits of codes 0..7/8..15, v16 the nibble
    // mask, v26 the nonzero-magnitude lanes of either half.
    a.adr(1, constant_data)?;
    for (register, offset) in [(17_u8, 0_u32), (18, 16), (16, 32), (26, 48)] {
        a.add_imm64(2, 1, offset as u16)?;
        a.emit_word(0x3dc0_0000 | (2 << 5) | u32::from(register)); // ldr q, [x2]
    }
    // Row batches.
    a.store(Width::Dword, 31, 31, C_ROW)?;
    let (batch, done) = (a.label(), a.label());
    a.bind(batch)?;
    a.load(Width::Dword, 1, 31, C_ROW)?;
    a.load(Width::Dword, 2, 31, C_N)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, done)?;
    a.sub_reg64(3, 2, 1)?;
    a.mov_imm64(4, CORE_ROWS)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, C_ROWS)?;
    // Stage the batch's codes and exponents: with pitch 1 the rows are one
    // run of each plane; otherwise each row is physical row (row + i) · pitch.
    let (rowwise, staged) = (a.label(), a.label());
    a.load(Width::Dword, 1, 31, C_PITCH)?;
    a.cmp_imm64(1, 1)?;
    a.b_cond(Condition::Ne, rowwise)?;
    for (plane, row_bytes, buffer) in [(C_BLOCKS, C_RB, C_CODES), (C_SCALES, C_B, C_EXPONENTS)] {
        a.load(Width::Dword, 2, 31, row_bytes)?;
        a.load(Width::Dword, 1, 31, C_ROW)?;
        a.mul_reg64(10, 1, 2)?;
        a.load(Width::Dword, 1, 31, plane)?;
        a.add_reg64(10, 10, 1)?;
        a.load(Width::Dword, 1, 31, C_ROWS)?;
        a.mul_reg64(11, 1, 2)?;
        frame_address(&mut a, 9, buffer, 12)?;
        crate::compiler::native_core::call_copy(&mut a, copy_entry)?;
    }
    a.b(staged)?;
    a.bind(rowwise)?;
    a.mov_imm64(21, 0)?;
    let stage = a.label();
    a.bind(stage)?;
    a.load(Width::Dword, 2, 31, C_ROWS)?;
    a.cmp_reg64(21, 2)?;
    a.b_cond(Condition::Cs, staged)?;
    a.load(Width::Dword, 22, 31, C_ROW)?;
    a.add_reg64(22, 22, 21)?;
    a.load(Width::Dword, 2, 31, C_PITCH)?;
    a.mul_reg64(22, 22, 2)?; // physical row
    for (plane, row_bytes, buffer) in [(C_BLOCKS, C_RB, C_CODES), (C_SCALES, C_B, C_EXPONENTS)] {
        a.load(Width::Dword, 11, 31, row_bytes)?;
        a.mul_reg64(10, 22, 11)?;
        a.load(Width::Dword, 2, 31, plane)?;
        a.add_reg64(10, 10, 2)?;
        a.mul_reg64(9, 21, 11)?;
        frame_address(&mut a, 12, buffer, 13)?;
        a.add_reg64(9, 9, 12)?;
        crate::compiler::native_core::call_copy(&mut a, copy_entry)?;
    }
    a.add_imm64(21, 21, 1)?;
    a.b(stage)?;
    a.bind(staged)?;
    // Decode: X5 codes, X7 exponents, X8 BF16 out, X13 blocks left, X14 rows left.
    frame_address(&mut a, 5, C_CODES, 6)?;
    frame_address(&mut a, 7, C_EXPONENTS, 6)?;
    a.load(Width::Dword, 14, 31, C_ROWS)?;
    a.mov_imm64(21, 0)?;
    let (row, rows_done) = (a.label(), a.label());
    a.bind(row)?;
    a.cmp_reg64(21, 14)?;
    a.b_cond(Condition::Cs, rows_done)?;
    a.load(Width::Dword, 8, 31, C_KP2)?;
    a.mul_reg64(8, 8, 21)?;
    frame_address(&mut a, 6, C_OUT, 13)?;
    a.add_reg64(8, 8, 6)?;
    a.load(Width::Dword, 13, 31, C_B)?;
    let block = a.label();
    a.bind(block)?;
    a.emit_word(0x3cc1_0400 | (5 << 5)); // ldr q0, [x5], #16
    a.load(Width::Byte, 6, 7, 0)?;
    a.add_imm64(7, 7, 1)?;
    a.sub_imm64(6, 6, 127)?;
    a.lsl_imm64(6, 6, 7)?;
    a.emit_word(0x4e02_0c00 | (6 << 5) | 20); // dup v20.8h, w6
    // The block's table: the exponent added to every nonzero value, split
    // into low and high byte tables (v23, v24).
    a.emit_word(simd(0x4e20_1c00, 21, 20, 26)); // and v21.16b, v20.16b, v26.16b
    a.emit_word(simd(0x4e60_8400, 22, 18, 21)); // add v22.8h, v18.8h, v21.8h
    a.emit_word(simd(0x4e60_8400, 21, 17, 21)); // add v21.8h, v17.8h, v21.8h
    a.emit_word(simd(0x4e00_1800, 23, 21, 22)); // uzp1 v23.16b, v21.16b, v22.16b
    a.emit_word(simd(0x4e00_5800, 24, 21, 22)); // uzp2 v24.16b, v21.16b, v22.16b
    a.emit_word(simd(0x4e20_1c00, 1, 0, 16)); // and v1.16b, v0.16b, v16.16b
    a.emit_word(0x6f0c_0400 | 2); // ushr v2.16b, v0.16b, #4
    a.emit_word(simd(0x4e00_3800, 3, 1, 2)); // zip1 v3.16b, v1.16b, v2.16b
    a.emit_word(simd(0x4e00_7800, 4, 1, 2)); // zip2 v4.16b, v1.16b, v2.16b
    for (index, outputs) in [(3_u8, [21_u8, 22]), (4, [28, 29])] {
        a.emit_word(simd(0x4e00_0000, 5, 23, index)); // tbl v5.16b, {v23.16b}, vI
        a.emit_word(simd(0x4e00_0000, 6, 24, index)); // tbl v6.16b, {v24.16b}, vI
        a.emit_word(simd(0x4e00_3800, outputs[0], 5, 6)); // zip1
        a.emit_word(simd(0x4e00_7800, outputs[1], 5, 6)); // zip2
    }
    for value in [21_u8, 22, 28, 29] {
        a.emit_word(0x3c81_0400 | (8 << 5) | u32::from(value)); // str qV, [x8], #16
    }
    a.sub_imm64(13, 13, 1)?;
    a.cmp_imm64(13, 0)?;
    a.b_cond(Condition::Ne, block)?;
    a.add_imm64(21, 21, 1)?;
    a.b(row)?;
    a.bind(rows_done)?;
    // BF16 rows to W' rows row.. of Kp columns.
    a.load(Width::Dword, 1, 31, C_ROW)?;
    a.load(Width::Dword, 2, 31, C_KP2)?;
    a.mul_reg64(9, 1, 2)?;
    a.load(Width::Dword, 3, 31, C_W)?;
    a.add_reg64(9, 9, 3)?;
    frame_address(&mut a, 10, C_OUT, 12)?;
    a.load(Width::Dword, 11, 31, C_ROWS)?;
    a.mul_reg64(11, 11, 2)?;
    crate::compiler::native_core::call_copy(&mut a, copy_entry)?;
    a.load(Width::Dword, 1, 31, C_ROW)?;
    a.load(Width::Dword, 2, 31, C_ROWS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, C_ROW)?;
    a.b(batch)?;
    a.bind(done)?;
    a.dsb_sy();
    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.b(returned)?;
    a.bind(outside)?;
    a.mov_imm64(0, 1)?;
    a.bind(returned)?;
    for (index, register) in (16..=29_u8).enumerate() {
        // ldr qR, [sp, #C_VECTORS + 16·index]
        a.emit_word(0x3dc0_0000 | (((C_VECTORS + 16 * index as u32) / 16) << 10) | (31 << 5)
            | u32::from(register));
    }
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(CORE_FRAME)?;
    a.ret(30)?;
    crate::compiler::native_core::append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// The dequantization callable over `pes` fused PEs. X19 holds the
/// [`DEQUANTIZE_SLOTS`] register file, X20 the guest memory base. It writes
/// N BF16 rows of Kp columns to W': row `r` holds the values of physical row
/// `r · pitch` and zero columns K..Kp. Status X0: 0 done, 1 a geometry
/// outside the device form (K % 64, N % 4, Kp − K ∉ {0, 16, …, 128}, planes
/// outside HBM or off their 32- and 8-byte boundaries), 37 a device stall.
pub fn emit_dequantize_vector(pes: usize) -> Result<NativeDeviceTask, String> {
    if pes == 0 || pes > MAX_PES { return Err(String::from("MXFP4 dequantization PE count")); }
    let mut a = RngdAssembler::new();
    let (skip, outside, finished, stalled, returned) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    a.b(skip)?;
    let mut mains = Vec::new();
    mains.extend_from_slice(scale_main()?.bytes());
    mains.resize(MAIN_STEP as usize, 0);
    mains.extend_from_slice(dequant_main()?.bytes());
    mains.resize(2 * MAIN_STEP as usize, 0);
    let main_data = a.append_data_aligned(&mains, 16)?;
    let page_table = a.append_data_aligned(&sram_page_table(), 64)?;
    let table_data = a.append_data_aligned(&pair_table(), 256)?;
    a.bind(skip)?;
    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local, guest) in [(0_u32, L_BLOCKS, true), (1, L_SCALES, true), (2, L_N, false),
        (3, L_K, false), (4, L_PITCH, false), (5, L_W, true), (6, L_KP, false)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        if guest { a.add_reg64(1, 20, 1)?; }
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, L_REGION)?;
    // Geometry.
    a.load(Width::Dword, 1, 31, L_N)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.mov_imm64(2, 3)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, outside)?;
    a.mov_imm64(2, 0xffff)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    a.load(Width::Dword, 1, 31, L_PITCH)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, outside)?;
    a.load(Width::Dword, 1, 31, L_K)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, outside)?;
    a.mov_imm64(2, 63)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, outside)?;
    a.mov_imm64(2, FRAGMENT_BYTES / 2)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    a.load(Width::Dword, 3, 31, L_KP)?;
    a.cmp_reg64(3, 1)?;
    a.b_cond(Condition::Cc, outside)?;
    a.sub_reg64(2, 3, 1)?;
    a.cmp_imm64(2, 128)?;
    a.b_cond(Condition::Hi, outside)?;
    a.mov_imm64(4, 15)?;
    a.and_reg64(4, 2, 4)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, outside)?;
    a.lsl_imm64(3, 3, 1)?;
    a.store(Width::Dword, 3, 31, L_KP2)?;
    a.lsr_imm64(2, 1, 1)?;
    a.store(Width::Dword, 2, 31, L_RB)?;
    a.lsr_imm64(2, 1, 5)?;
    a.store(Width::Dword, 2, 31, L_B)?;
    a.mov_imm64(4, HBM_FLOOR)?;
    for (local, mask) in [(L_BLOCKS, 31_u64), (L_SCALES, 7)] {
        a.load(Width::Dword, 1, 31, local)?;
        a.cmp_reg64(1, 4)?;
        a.b_cond(Condition::Cc, outside)?;
        a.mov_imm64(2, mask)?;
        a.and_reg64(2, 1, 2)?;
        a.cmp_imm64(2, 0)?;
        a.b_cond(Condition::Ne, outside)?;
    }
    // RMAX: the largest multiple of four within the BF16 row area, the code
    // area and the register file's exponent span ((R−1)·pitch + 1)·B + 7.
    a.load(Width::Dword, 1, 31, L_K)?;
    a.lsl_imm64(1, 1, 1)?;
    a.mov_imm64(2, ROW_BYTES)?;
    a.udiv_reg64(5, 2, 1)?;
    a.load(Width::Dword, 1, 31, L_RB)?;
    a.mov_imm64(2, CODE_BYTES)?;
    a.udiv_reg64(2, 2, 1)?;
    a.cmp_reg64(2, 5)?;
    a.csel64(5, 2, 5, Condition::Cc)?;
    a.load(Width::Dword, 1, 31, L_B)?;
    a.mov_imm64(2, VRF_WORDS.min(SCALE_BYTES) - 7)?;
    a.udiv_reg64(2, 2, 1)?;
    a.cmp_imm64(2, 1)?;
    a.b_cond(Condition::Cc, outside)?;
    a.sub_imm64(2, 2, 1)?;
    a.load(Width::Dword, 1, 31, L_PITCH)?;
    a.udiv_reg64(2, 2, 1)?;
    a.add_imm64(2, 2, 1)?;
    a.cmp_reg64(2, 5)?;
    a.csel64(5, 2, 5, Condition::Cc)?;
    a.lsr_imm64(5, 5, 2)?;
    a.lsl_imm64(5, 5, 2)?;
    a.cmp_imm64(5, 4)?;
    a.b_cond(Condition::Cc, outside)?;
    a.store(Width::Dword, 5, 31, L_RMAX)?;

    // Lead window of the fused PEs.
    a.store(Width::Dword, 31, 31, L_WINDOW)?;
    if pes > 1 {
        a.mov_imm64(3, 0xfffe0)?;
        a.load(Width::Dword, 2, 3, 0)?;
        a.load(Width::Dword, 4, 3, 8)?;
        a.add_imm64(2, 2, 0x80)?;
        a.lsl_imm64(2, 2, 3)?;
        a.mov_imm64(3, 3)?;
        a.and_reg64(4, 4, 3)?;
        a.add_reg64(2, 2, 4)?;
        a.lsl_imm64(2, 2, 29)?;
        a.store(Width::Dword, 2, 31, L_WINDOW)?;
    }
    // Main images and register-file row pieces into the region; a zero row.
    a.adr(1, main_data)?;
    region(&mut a, 2, R_MAIN)?;
    a.mov_imm64(3, 2 * MAIN_STEP / 8)?;
    let copy = a.label();
    a.bind(copy)?;
    a.load(Width::Dword, 4, 1, 0)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    region(&mut a, 2, R_SUB)?;
    for offset in (0..768).step_by(8) { a.store(Width::Dword, 31, 2, offset)?; }
    // LOADSFR operands: page table, the Mains.
    a.adr(1, page_table)?;
    a.mov_imm64(2, 0xff_0200_1000_0000)?;
    a.orr_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, OP_PAGE)?;
    for (local, offset) in [(OP_SCALE_MAIN, R_MAIN), (OP_DEQUANT_MAIN, R_MAIN + MAIN_STEP)] {
        region(&mut a, 1, offset)?;
        a.mov_imm64(2, 0xff_1000_a500_0000)?;
        a.orr_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for pe in 0..pes { table_descriptor(&mut a, table_data, pe)?; }
    for pe in pes..MAX_PES { empty_slot(&mut a, SL_TABLE, pe)?; }

    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let stack = |offset: u32| [TucOperand::Stack(offset), imm(0), imm(0), imm(0)];
    let slots = |table: u32| -> [TucOperand; 4] {
        std::array::from_fn(|pe| TucOperand::Stack(table + 8 * pe as u32))
    };
    let load = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait_dma = TucCommand::wait(false, 1, 0);
    let wait_exec = TucCommand::wait(false, 0, 0);

    // Zero columns K..Kp of the N rows of W' from the region's zero row.
    let padded = a.label();
    a.load(Width::Dword, 1, 31, L_KP)?;
    a.load(Width::Dword, 2, 31, L_K)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Eq, padded)?;
    region(&mut a, 22, R_PAD)?;
    clear(&mut a)?;
    region(&mut a, 1, R_ZERO)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.load(Width::Dword, 1, 31, L_W)?;
    a.load(Width::Dword, 2, 31, L_K)?;
    a.lsl_imm64(2, 2, 1)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    a.mov_imm64(7, 32)?;
    axis(&mut a, 0, 2, 7, 7)?;
    a.load(Width::Dword, 2, 31, L_KP)?;
    a.load(Width::Dword, 3, 31, L_K)?;
    a.sub_reg64(2, 2, 3)?;
    a.lsr_imm64(2, 2, 4)?; // (Kp − K)·2 / 32
    axis(&mut a, 1, 2, 7, 7)?;
    a.load(Width::Dword, 2, 31, L_N)?;
    a.mov_imm64(4, 0)?;
    a.load(Width::Dword, 3, 31, L_KP2)?;
    axis(&mut a, 2, 2, 4, 3)?;
    unit_axes(&mut a, 3)?;
    clean(&mut a, 22, 256)?;
    region(&mut a, 1, R_ZERO)?;
    a.mov_reg64(23, 1)?;
    clean(&mut a, 23, 256)?;
    a.store(Width::Dword, 22, 31, SL_PAD)?;
    let blank = imm(EMPTY_SLOT);
    let pad = [(dma, [TucOperand::Stack(SL_PAD), blank, blank, blank]), (wait_dma, empty)];
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&pad, 11, [12, 13, 14, 15], Some(stalled))?;
    a.bind(padded)?;

    a.store(Width::Dword, 31, 31, L_ROW)?;
    a.load(Width::Dword, 1, 31, L_N)?;
    a.store(Width::Dword, 1, 31, L_LEFT)?;
    let next_pass = a.label();
    a.bind(next_pass)?;
    a.load(Width::Dword, 1, 31, L_LEFT)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    // R = min(RMAX, max(4, 4·⌊left / (4·64·pes)⌋)); S = min(⌊left / R⌋, 64·pes).
    a.mov_imm64(2, 4 * SLICES * pes as u64)?;
    a.udiv_reg64(3, 1, 2)?;
    a.lsl_imm64(3, 3, 2)?;
    a.mov_imm64(4, 4)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cs)?;
    a.load(Width::Dword, 4, 31, L_RMAX)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, L_R)?;
    a.udiv_reg64(4, 1, 3)?;
    a.mov_imm64(2, SLICES * pes as u64)?;
    a.cmp_reg64(4, 2)?;
    a.csel64(4, 4, 2, Condition::Cc)?;
    a.store(Width::Dword, 4, 31, L_S)?;
    // SPAN = round8(((R − 1)·pitch + 1)·B).
    a.sub_imm64(3, 3, 1)?;
    a.load(Width::Dword, 2, 31, L_PITCH)?;
    a.mul_reg64(3, 3, 2)?;
    a.add_imm64(3, 3, 1)?;
    a.load(Width::Dword, 2, 31, L_B)?;
    a.mul_reg64(3, 3, 2)?;
    a.add_imm64(3, 3, 7)?;
    a.lsr_imm64(3, 3, 3)?;
    a.lsl_imm64(3, 3, 3)?;
    a.store(Width::Dword, 3, 31, L_SPAN)?;
    for pe in 0..pes {
        let (inactive, next) = (a.label(), a.label());
        pe_slices(&mut a, 5, pe)?;
        a.cmp_imm64(5, 0)?;
        a.b_cond(Condition::Eq, inactive)?;
        pass_descriptors(&mut a, pe)?;
        a.b(next)?;
        a.bind(inactive)?;
        for table in [SL_CODES, SL_SCALES, SL_OUT] { empty_slot(&mut a, table, pe)?; }
        a.bind(next)?;
    }
    for pe in pes..MAX_PES {
        for table in [SL_CODES, SL_SCALES, SL_OUT] { empty_slot(&mut a, table, pe)?; }
    }
    patch_pass(&mut a)?;
    let table_command = TucCommand::registers(11, [0, 1, 0, 0], false)?;
    // Register-file load operand 1: four words a packet, log2 of the fused
    // slices (the supplied four-PE dequantization writes 8).
    let vrf_slices = (4_u64 << 32) | (u64::from((SLICES * pes as u64).ilog2()) << 8);
    let commands = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (load, stack(OP_PAGE)),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
        (dma, slots(SL_TABLE)), (wait_dma, empty),
        (table_command, [imm(TABLE_OPERANDS[0]), imm(TABLE_OPERANDS[1]), imm(0), imm(0)]),
        (dma, slots(SL_CODES)), (wait_dma, empty),
        (dma, slots(SL_SCALES)), (wait_dma, empty),
        (load, stack(OP_SCALE_MAIN)),
        (TucCommand::execute(false, 0, 0x2b), empty), (wait_exec, empty),
        // The register-file load runs in the Sub context; its WAIT orders
        // it before the Main-context reader.
        (TucCommand::registers(13, [0, 1, 2, 3], false)?, [TucOperand::Stack(OP_VRF_SOURCE),
            imm(vrf_slices), TucOperand::Stack(OP_VRF_ROWS), imm(0)]),
        (TucCommand::wait(true, 0, 0), empty),
        (load, stack(OP_DEQUANT_MAIN)),
        (TucCommand::execute(false, 0, 0x2b), empty), (wait_exec, empty),
        (dma, slots(SL_OUT)), (wait_dma, empty),
    ];
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))?;
    // ROW += S·R; LEFT −= S·R.
    a.load(Width::Dword, 1, 31, L_S)?;
    a.load(Width::Dword, 2, 31, L_R)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, L_ROW)?;
    a.add_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, L_ROW)?;
    a.load(Width::Dword, 2, 31, L_LEFT)?;
    a.sub_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, L_LEFT)?;
    a.b(next_pass)?;

    a.bind(outside)?;
    a.mov_imm64(0, 1)?;
    a.b(returned)?;
    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.b(returned)?;
    a.bind(stalled)?;
    a.mov_imm64(0, 37)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

// Fused expert GEMV: the vector dequantization writes the BF16 weight rows
// into slice SRAM and the grouped GEMV Main streams them against the input
// row in the TRF.

/// Slice SRAM of the fused GEMV beside the dequantization areas: the input
/// row and the sums (one eight-byte cell a row: Commit addresses advance in
/// eight-byte steps); the weight rows take the BF16 row area from
/// `ROW_SRAM` up to `G_SRAM_END`.
const G_INPUT_SRAM: u64 = 0x0;
const G_COMMIT_SRAM: u64 = 0x2000;
const G_COMMIT_BYTES: u64 = 0x1000;
const G_SRAM_END: u64 = 0x8_0000;
/// Input rows of one fused call at most.
pub const GEMV_MAX_ROWS: u64 = 16;
/// EXEC pairs (two weight rows each) of one batch.
const G_PAIRS: u64 = 8;
/// Integer register slots of [`emit_gemv`]: X, code plane, exponent plane,
/// Y, M, N, K, pitch, X row stride in elements. X, the planes and Y are
/// guest offsets.
pub const GEMV_SLOTS: usize = 9;

// Frame words past the dequantization frame's words (which the shared
// descriptor helpers address).
const G_INPUT: u32 = 448;
const G_OUTPUT: u32 = 456;
const G_M: u32 = 464;
const G_ISTRIDE: u32 = 472;
const G_P: u32 = 480;
const G_SPE: u32 = 488;
const G_RS: u32 = 496;
const G_R0: u32 = 504;
const G_ROW: u32 = 512;
const G_PAIR: u32 = 520;
const G_BLOCK: u32 = 528;
const GO_GEMV: [u32; 2] = [536, 544];
const GO_TRF: u32 = 552;
/// Fetch and commit base of each EXEC pair of a batch.
const GO_EXEC: u32 = 584;
const GS_INPUT: u32 = 712;
const GS_Y: u32 = 744;
const GS_GATHER: u32 = 776;
const G_LOCALS: u32 = 816;
/// Descriptor sets (one 256-byte descriptor a PE) on 256-byte boundaries,
/// then the SCM stage of one input row: the gathered cells (8N bytes) and
/// the packed FP32 row (4N bytes).
const R_INPUT: u64 = (R_ZERO + 256).next_multiple_of(256);
const R_Y: u64 = R_INPUT + 1024;
const R_GATHER: u64 = R_Y + 1024;
const R_STAGE: u64 = R_GATHER + 1024;
/// Widest N of the SCM stage.
const G_MAX_OUTPUTS: u64 = 3072;
const G_REGION_BYTES: u32 = (R_STAGE + 12 * G_MAX_OUTPUTS) as u32;
const G_FRAME: u32 = G_LOCALS + 256 + G_REGION_BYTES;
/// Native stack of [`emit_gemv`].
pub const GEMV_STACK_BYTES: usize = G_FRAME as usize;
/// Block data of one K: the GEMV Main image, then the TRF image.
const G_BLOCK_TRF: u64 = 1344;
const G_BLOCK_BYTES: usize = 1600;

/// The GEMV Main and TRF images of K = `columns`: two weight rows a EXEC
/// from `ROW_SRAM` (row pitch 2K), one eight-byte cell (the FP32 sum twice)
/// a row at `G_COMMIT_SRAM`, the input row from `G_INPUT_SRAM`.
fn gemv_block(columns: u64) -> Result<Vec<u8>, String> {
    let gemv = NativeGroupedBf16Gemv::new(columns)?;
    if gemv.padded_columns != columns { return Err(String::from("fused GEMV K off the BF16 packets")); }
    let configuration = gemv.configuration(0x1000, 0x1_0000_0000, 0x3_0000_0000)?;
    let mut main = configuration.main_sfr.clone();
    main.set_u32(0x18, ROW_SRAM as u32)?;
    main.set_u32(0x108, G_COMMIT_SRAM as u32)?;
    main.set_i32(0x120, 8)?;
    let mut trf = configuration.trf_sfr;
    let flits = u64::from(gemv.reduction_flits);
    let put16 = |bytes: &mut [u8; 256], at: usize, value: u64| -> Result<(), String> {
        let value = u16::try_from(value).map_err(|_| "fused GEMV TRF field exceeds u16")?;
        bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        Ok(())
    };
    put16(&mut trf, 0x10, 4 * flits)?;
    put16(&mut trf, 0x40, flits)?;
    put16(&mut trf, 0x44, 4 * flits)?;
    let geometry = 0x0010_0100_0000_0004_u64 | (flits << 28);
    trf[0x80..0x88].copy_from_slice(&geometry.to_le_bytes());
    let mut data = vec![0_u8; G_BLOCK_BYTES];
    data[..1320].copy_from_slice(main.bytes());
    data[G_BLOCK_TRF as usize..][..256].copy_from_slice(&trf);
    Ok(data)
}

/// The code and exponent descriptors of PE `pe` for the pass at row G_R0
/// of L_R rows: PE p's channels p·P.., slice s's rows s·R + r0.., one code
/// row (RB bytes) and one exponent span (SPAN bytes) a fragment.
fn gemv_pass_descriptors(a: &mut RngdAssembler, pe: usize) -> Result<(), String> {
    a.load(Width::Dword, 6, 31, G_R0)?;
    if pe > 0 {
        a.load(Width::Dword, 2, 31, G_P)?;
        a.mov_imm64(3, pe as u64)?;
        a.mul_reg64(2, 2, 3)?;
        a.add_reg64(6, 6, 2)?;
    }
    region(a, 22, R_CODES + 256 * pe as u64)?;
    clear(a)?;
    a.load(Width::Dword, 2, 31, L_PITCH)?;
    a.load(Width::Dword, 3, 31, L_RB)?;
    a.mul_reg64(4, 2, 3)?; // pitch · RB
    a.mul_reg64(1, 6, 4)?;
    a.load(Width::Dword, 2, 31, L_BLOCKS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.mov_imm64(1, SLICE_WINDOW + CODE_SRAM)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    axis(a, 0, 2, 3, 3)?;
    a.load(Width::Dword, 2, 31, L_R)?;
    axis(a, 1, 2, 4, 3)?;
    a.load(Width::Dword, 2, 31, G_RS)?;
    a.mul_reg64(4, 4, 2)?; // R · pitch · RB
    a.mov_imm64(3, SLICE_STRIDE)?;
    a.load(Width::Dword, 5, 31, G_SPE)?;
    axis(a, 2, 5, 4, 3)?;
    unit_axes(a, 3)?;
    publish(a, SL_CODES, pe)?;
    region(a, 22, R_SCALES + 256 * pe as u64)?;
    clear(a)?;
    a.load(Width::Dword, 2, 31, L_PITCH)?;
    a.load(Width::Dword, 3, 31, L_B)?;
    a.mul_reg64(4, 2, 3)?; // pitch · B
    a.mul_reg64(1, 6, 4)?;
    a.load(Width::Dword, 2, 31, L_SCALES)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.mov_imm64(1, SLICE_WINDOW + SCALE_SRAM)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    a.load(Width::Dword, 7, 31, L_SPAN)?;
    axis(a, 0, 2, 7, 7)?;
    a.load(Width::Dword, 2, 31, G_RS)?;
    a.mul_reg64(4, 4, 2)?; // R · pitch · B
    a.mov_imm64(3, SLICE_STRIDE)?;
    a.load(Width::Dword, 5, 31, G_SPE)?;
    axis(a, 1, 5, 4, 3)?;
    unit_axes(a, 2)?;
    publish(a, SL_SCALES, pe)
}

/// The input-row descriptors of PE `pe` for input row G_ROW: X row m into
/// INPUT of the PE's S slices; the S slices' R cells (eight bytes each) to
/// the SCM stage at cell p·P; the packed FP32 run p·P.. of the stage to
/// Y[m, p·P ..].
fn gemv_row_descriptors(a: &mut RngdAssembler, pe: usize) -> Result<(), String> {
    region(a, 22, R_INPUT + 256 * pe as u64)?;
    clear(a)?;
    a.load(Width::Dword, 1, 31, G_ROW)?;
    a.load(Width::Dword, 2, 31, G_ISTRIDE)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 1)?;
    a.load(Width::Dword, 2, 31, G_INPUT)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.mov_imm64(1, SLICE_WINDOW + G_INPUT_SRAM)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    a.load(Width::Dword, 4, 31, L_K)?;
    a.lsl_imm64(4, 4, 1)?;
    axis(a, 0, 2, 4, 4)?;
    a.mov_imm64(4, 0)?;
    a.mov_imm64(3, SLICE_STRIDE)?;
    a.load(Width::Dword, 5, 31, G_SPE)?;
    axis(a, 1, 5, 4, 3)?;
    unit_axes(a, 2)?;
    publish(a, GS_INPUT, pe)?;
    // Gather: slice cells → stage cells p·P + s·R.
    region(a, 22, R_GATHER + 256 * pe as u64)?;
    clear(a)?;
    a.mov_imm64(1, SLICE_WINDOW + G_COMMIT_SRAM)?;
    a.store(Width::Dword, 1, 22, 0x10)?;
    region(a, 1, R_STAGE)?;
    if pe > 0 {
        a.load(Width::Dword, 2, 31, G_P)?;
        a.mov_imm64(3, 8 * pe as u64)?;
        a.mul_reg64(2, 2, 3)?;
        a.add_reg64(1, 1, 2)?;
        globalize(a, 1, pe)?;
    }
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    a.load(Width::Dword, 4, 31, G_RS)?;
    a.lsl_imm64(4, 4, 3)?; // R · 8
    axis(a, 0, 2, 4, 4)?;
    a.mov_imm64(3, SLICE_STRIDE)?;
    a.load(Width::Dword, 5, 31, G_SPE)?;
    axis(a, 1, 5, 3, 4)?;
    unit_axes(a, 2)?;
    publish(a, GS_GATHER, pe)?;
    // Y: the packed run of the PE (4P bytes) from the stage.
    region(a, 22, R_Y + 256 * pe as u64)?;
    clear(a)?;
    a.load(Width::Dword, 2, 31, L_N)?;
    region(a, 1, R_STAGE)?;
    a.lsl_imm64(3, 2, 3)?;
    a.add_reg64(1, 1, 3)?; // packed row after the 8N cell bytes
    a.load(Width::Dword, 3, 31, G_P)?;
    a.lsl_imm64(4, 3, 2)?; // 4P
    if pe > 0 {
        a.mov_imm64(5, pe as u64)?;
        a.mul_reg64(5, 5, 4)?;
        a.add_reg64(1, 1, 5)?;
        globalize(a, 1, pe)?;
    }
    a.store(Width::Dword, 1, 22, 0x10)?;
    // Y + (m·N + p·P)·4.
    a.load(Width::Dword, 1, 31, G_ROW)?;
    a.mul_reg64(1, 1, 2)?;
    if pe > 0 {
        a.mov_imm64(5, pe as u64)?;
        a.mul_reg64(5, 5, 3)?;
        a.add_reg64(1, 1, 5)?;
    }
    a.lsl_imm64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, G_OUTPUT)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 22, 0x18)?;
    a.mov_imm64(2, 1)?;
    axis(a, 0, 2, 4, 4)?;
    unit_axes(a, 1)?;
    publish(a, GS_Y, pe)
}

/// Apply DC CIVAC (`invalidate` false: DC CVAC) to [X{address},
/// X{address} + X{bytes}). Uses X8..X11.
fn maintain(a: &mut RngdAssembler, address: u8, bytes: u8, invalidate: bool) -> Result<(), String> {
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
    a.add_reg64(9, address, bytes)?;
    let (next, done) = (a.label(), a.label());
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(8, 9)?;
    a.b_cond(Condition::Cs, done)?;
    if invalidate { a.dc_civac(8)?; } else { a.dc_cvac(8)?; }
    a.add_reg64(8, 8, 10)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}

/// The fused expert GEMV over `pes` fused PEs: Y[m, n] = Σ_k W[n, k] ·
/// X[m, k] for M ≤ [`GEMV_MAX_ROWS`] BF16 input rows and N MXFP4 weight
/// rows (row `n` reads physical row `n · pitch` of the planes), Y FP32 rows
/// of N values. X19 holds the [`GEMV_SLOTS`] register file, X20 the guest
/// memory base.
///
/// PE p takes channels p·P.. (P = N/pes), slice s of it rows s·R.. (R the
/// least multiple of eight dividing P with P/R ≤ 64). Passes of the vector
/// dequantization ([`emit_dequantize_vector`]: tensor DMA, exponent Main,
/// register-file load, table-fetch Main) commit the slice's BF16 rows to
/// slice SRAM from `ROW_SRAM`, row pitch 2K. For each input row the TRF
/// takes X[m] and the grouped GEMV Main runs two weight rows a EXEC from
/// that SRAM; Commit writes each sum as an eight-byte cell, one DMA a PE
/// gathers the slices' cells into SCM, the core keeps the first word of
/// every cell, and one DMA a PE moves its packed run to Y[m]. The sums follow the GEMV order: each
/// product root adds sixteen consecutive K products, the accumulator adds
/// the roots in K order. K takes the compiled `columns`.
///
/// Status X0: 0 done, 1 a geometry outside the form, 37 a device stall.
pub fn emit_gemv(pes: usize, columns: &[u64]) -> Result<NativeDeviceTask, String> {
    if pes == 0 || pes > MAX_PES { return Err(String::from("fused GEMV PE count")); }
    let mut a = RngdAssembler::new();
    let (skip, outside, finished, stalled, returned) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    a.b(skip)?;
    let mut mains = Vec::new();
    mains.extend_from_slice(scale_main()?.bytes());
    mains.resize(MAIN_STEP as usize, 0);
    mains.extend_from_slice(dequant_main()?.bytes());
    mains.resize(2 * MAIN_STEP as usize, 0);
    let main_data = a.append_data_aligned(&mains, 16)?;
    let page_table = a.append_data_aligned(&sram_page_table(), 64)?;
    let table_data = a.append_data_aligned(&pair_table(), 256)?;
    let mut widths = columns.iter().copied()
        .filter(|&k| k > 0 && k % 64 == 0 && 2 * k <= FRAGMENT_BYTES).collect::<Vec<_>>();
    widths.sort_unstable();
    widths.dedup();
    let mut blocks = Vec::new();
    for &k in &widths { blocks.push((k, a.append_data_aligned(&gemv_block(k)?, 256)?)); }
    a.bind(skip)?;
    a.reserve_stack(G_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local, guest) in [(0_u32, G_INPUT, true), (1, L_BLOCKS, true), (2, L_SCALES, true),
        (3, G_OUTPUT, true), (4, G_M, false), (5, L_N, false), (6, L_K, false), (7, L_PITCH, false),
        (8, G_ISTRIDE, false)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        if guest { a.add_reg64(1, 20, 1)?; }
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.add_imm64(1, 31, (G_LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, L_REGION)?;
    // The block of this K.
    let found = a.label();
    a.load(Width::Dword, 1, 31, L_K)?;
    for &(k, label) in &blocks {
        let next = a.label();
        a.mov_imm64(2, k)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Ne, next)?;
        a.adr(3, label)?;
        a.store(Width::Dword, 3, 31, G_BLOCK)?;
        a.b(found)?;
        a.bind(next)?;
    }
    a.b(outside)?;
    a.bind(found)?;
    // Geometry: 1 ≤ M ≤ GEMV_MAX_ROWS, a nonzero pitch, P = N/pes.
    a.load(Width::Dword, 1, 31, G_M)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.cmp_imm64(1, GEMV_MAX_ROWS as u16)?;
    a.b_cond(Condition::Hi, outside)?;
    a.load(Width::Dword, 1, 31, L_PITCH)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, outside)?;
    a.load(Width::Dword, 1, 31, L_N)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.mov_imm64(2, pes as u64)?;
    a.udiv_reg64(3, 1, 2)?;
    a.mul_reg64(4, 3, 2)?;
    a.cmp_reg64(4, 1)?;
    a.b_cond(Condition::Ne, outside)?;
    a.store(Width::Dword, 3, 31, G_P)?;
    a.mov_imm64(2, G_MAX_OUTPUTS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    a.lsl_imm64(2, 3, 2)?;
    a.mov_imm64(4, FRAGMENT_BYTES)?;
    a.cmp_reg64(2, 4)?;
    a.b_cond(Condition::Hi, outside)?;
    a.load(Width::Dword, 1, 31, L_K)?;
    a.lsr_imm64(2, 1, 1)?;
    a.store(Width::Dword, 2, 31, L_RB)?;
    a.lsr_imm64(2, 1, 5)?;
    a.store(Width::Dword, 2, 31, L_B)?;
    // R: the least multiple of eight from ⌈P/64⌉ that divides P; a slice's
    // R sums then form one HBM fragment of whole 32-byte units.
    a.add_imm64(4, 3, (SLICES - 1) as u16)?;
    a.lsr_imm64(4, 4, 6)?;
    a.add_imm64(4, 4, 7)?;
    a.lsr_imm64(4, 4, 3)?;
    a.lsl_imm64(4, 4, 3)?;
    let (search, divides) = (a.label(), a.label());
    a.bind(search)?;
    a.cmp_reg64(4, 3)?;
    a.b_cond(Condition::Hi, outside)?;
    a.udiv_reg64(5, 3, 4)?;
    a.mul_reg64(6, 5, 4)?;
    a.cmp_reg64(6, 3)?;
    a.b_cond(Condition::Eq, divides)?;
    a.add_imm64(4, 4, 8)?;
    a.b(search)?;
    a.bind(divides)?;
    a.store(Width::Dword, 4, 31, G_RS)?;
    a.store(Width::Dword, 5, 31, G_SPE)?;
    // The EXEC rows (R up to whole batches of 2·G_PAIRS) fit the weight
    // area and the commit area.
    a.add_imm64(5, 4, (2 * G_PAIRS - 1) as u16)?;
    a.lsr_imm64(5, 5, (2 * G_PAIRS).ilog2() as u8)?;
    a.lsl_imm64(5, 5, (2 * G_PAIRS).ilog2() as u8)?;
    a.lsl_imm64(6, 5, 3)?;
    a.add_imm64(6, 6, 16)?;
    a.mov_imm64(2, G_COMMIT_BYTES)?;
    a.cmp_reg64(6, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    a.load(Width::Dword, 1, 31, L_K)?;
    a.lsl_imm64(1, 1, 1)?;
    a.mul_reg64(6, 5, 1)?;
    a.mov_imm64(2, G_SRAM_END - ROW_SRAM)?;
    a.cmp_reg64(6, 2)?;
    a.b_cond(Condition::Hi, outside)?;
    // HBM operands on their fragment boundaries: X rows, codes and Y at 32
    // bytes, exponents at 8.
    a.mov_imm64(4, HBM_FLOOR)?;
    for (local, mask) in [(G_INPUT, 31_u64), (L_BLOCKS, 31), (L_SCALES, 7), (G_OUTPUT, 31)] {
        a.load(Width::Dword, 1, 31, local)?;
        a.cmp_reg64(1, 4)?;
        a.b_cond(Condition::Cc, outside)?;
        a.mov_imm64(2, mask)?;
        a.and_reg64(2, 1, 2)?;
        a.cmp_imm64(2, 0)?;
        a.b_cond(Condition::Ne, outside)?;
    }
    a.load(Width::Dword, 1, 31, G_ISTRIDE)?;
    a.mov_imm64(2, 15)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, outside)?;
    // RMAX: pass rows within the register file's exponent span and the code
    // area, a multiple of four.
    a.load(Width::Dword, 1, 31, L_B)?;
    a.mov_imm64(2, VRF_WORDS.min(SCALE_BYTES) - 7)?;
    a.udiv_reg64(2, 2, 1)?;
    a.cmp_imm64(2, 1)?;
    a.b_cond(Condition::Cc, outside)?;
    a.sub_imm64(2, 2, 1)?;
    a.load(Width::Dword, 1, 31, L_PITCH)?;
    a.udiv_reg64(2, 2, 1)?;
    a.add_imm64(5, 2, 1)?;
    a.load(Width::Dword, 1, 31, L_RB)?;
    a.mov_imm64(2, CODE_BYTES)?;
    a.udiv_reg64(2, 2, 1)?;
    a.cmp_reg64(2, 5)?;
    a.csel64(5, 2, 5, Condition::Cc)?;
    a.lsr_imm64(5, 5, 2)?;
    a.lsl_imm64(5, 5, 2)?;
    a.cmp_imm64(5, 4)?;
    a.b_cond(Condition::Cc, outside)?;
    a.store(Width::Dword, 5, 31, L_RMAX)?;

    // Lead window of the fused PEs.
    a.store(Width::Dword, 31, 31, L_WINDOW)?;
    if pes > 1 {
        a.mov_imm64(3, 0xfffe0)?;
        a.load(Width::Dword, 2, 3, 0)?;
        a.load(Width::Dword, 4, 3, 8)?;
        a.add_imm64(2, 2, 0x80)?;
        a.lsl_imm64(2, 2, 3)?;
        a.mov_imm64(3, 3)?;
        a.and_reg64(4, 4, 3)?;
        a.add_reg64(2, 2, 4)?;
        a.lsl_imm64(2, 2, 29)?;
        a.store(Width::Dword, 2, 31, L_WINDOW)?;
    }
    // Main images into the region; LOADSFR operands.
    a.adr(1, main_data)?;
    region(&mut a, 2, R_MAIN)?;
    a.mov_imm64(3, 2 * MAIN_STEP / 8)?;
    let copy = a.label();
    a.bind(copy)?;
    a.load(Width::Dword, 4, 1, 0)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    a.adr(1, page_table)?;
    a.mov_imm64(2, 0xff_0200_1000_0000)?;
    a.orr_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, OP_PAGE)?;
    for (local, offset) in [(OP_SCALE_MAIN, R_MAIN), (OP_DEQUANT_MAIN, R_MAIN + MAIN_STEP)] {
        region(&mut a, 1, offset)?;
        a.mov_imm64(2, 0xff_1000_a500_0000)?;
        a.orr_reg64(1, 1, 2)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, G_BLOCK)?;
    for (context, local) in [(0x10_u64, GO_GEMV[0]), (0x18, GO_GEMV[1])] {
        a.mov_imm64(2, (0xff_u64 << 48) | (context << 40) | 0xa500_0000)?;
        a.orr_reg64(2, 1, 2)?;
        a.store(Width::Dword, 2, 31, local)?;
    }
    for index in 0..4_u64 {
        a.mov_imm64(2, G_BLOCK_TRF + 64 * index)?;
        a.add_reg64(2, 1, 2)?;
        a.mov_imm64(3, 0xff_0100_0800_0000 + index * 0x40_0000_0000)?;
        a.orr_reg64(2, 2, 3)?;
        a.store(Width::Dword, 2, 31, GO_TRF + 8 * index as u32)?;
    }
    for pe in 0..pes { table_descriptor(&mut a, table_data, pe)?; }
    for pe in pes..MAX_PES {
        for table in [SL_TABLE, SL_CODES, SL_SCALES, GS_INPUT, GS_GATHER, GS_Y] {
            empty_slot(&mut a, table, pe)?;
        }
    }

    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let stack = |offset: u32| [TucOperand::Stack(offset), imm(0), imm(0), imm(0)];
    let slots = |table: u32| -> [TucOperand; 4] {
        std::array::from_fn(|pe| TucOperand::Stack(table + 8 * pe as u32))
    };
    let load = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait_dma = TucCommand::wait(false, 1, 0);
    let wait_exec = TucCommand::wait(false, 0, 0);
    let preamble = [
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (load, stack(OP_PAGE)),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    let vrf_slices = (4_u64 << 32) | (u64::from((SLICES * pes as u64).ilog2()) << 8);

    // Dequantization passes: rows r0.. of every slice into ROW_SRAM + r0·2K.
    a.store(Width::Dword, 31, 31, G_R0)?;
    let (next_pass, passes_done) = (a.label(), a.label());
    a.bind(next_pass)?;
    a.load(Width::Dword, 1, 31, G_R0)?;
    a.load(Width::Dword, 2, 31, G_RS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, passes_done)?;
    a.sub_reg64(3, 2, 1)?;
    a.load(Width::Dword, 4, 31, L_RMAX)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, L_R)?;
    // SPAN = round8(((Rp − 1)·pitch + 1)·B).
    a.sub_imm64(3, 3, 1)?;
    a.load(Width::Dword, 2, 31, L_PITCH)?;
    a.mul_reg64(3, 3, 2)?;
    a.add_imm64(3, 3, 1)?;
    a.load(Width::Dword, 2, 31, L_B)?;
    a.mul_reg64(3, 3, 2)?;
    a.add_imm64(3, 3, 7)?;
    a.lsr_imm64(3, 3, 3)?;
    a.lsl_imm64(3, 3, 3)?;
    a.store(Width::Dword, 3, 31, L_SPAN)?;
    for pe in 0..pes { gemv_pass_descriptors(&mut a, pe)?; }
    // The dequantization Main commits at ROW_SRAM + r0·2K.
    region(&mut a, 23, R_MAIN + MAIN_STEP)?;
    a.load(Width::Dword, 1, 31, G_R0)?;
    a.load(Width::Dword, 2, 31, L_K)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 1)?;
    a.mov_imm64(2, ROW_SRAM)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Word, 1, 23, 0x108)?;
    patch_pass(&mut a)?;
    let table_command = TucCommand::registers(11, [0, 1, 0, 0], false)?;
    let mut commands = preamble.to_vec();
    commands.extend([
        (dma, slots(SL_TABLE)), (wait_dma, empty),
        (table_command, [imm(TABLE_OPERANDS[0]), imm(TABLE_OPERANDS[1]), imm(0), imm(0)]),
        (dma, slots(SL_CODES)), (wait_dma, empty),
        (dma, slots(SL_SCALES)), (wait_dma, empty),
        (load, stack(OP_SCALE_MAIN)),
        (TucCommand::execute(false, 0, 0x2b), empty), (wait_exec, empty),
        (TucCommand::registers(13, [0, 1, 2, 3], false)?, [TucOperand::Stack(OP_VRF_SOURCE),
            imm(vrf_slices), TucOperand::Stack(OP_VRF_ROWS), imm(0)]),
        (TucCommand::wait(true, 0, 0), empty),
        (load, stack(OP_DEQUANT_MAIN)),
        (TucCommand::execute(false, 0, 0x2b), empty), (wait_exec, empty),
    ]);
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))?;
    a.load(Width::Dword, 1, 31, G_R0)?;
    a.load(Width::Dword, 2, 31, L_R)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, G_R0)?;
    a.b(next_pass)?;
    a.bind(passes_done)?;

    // The GEMV Main in both Main contexts and the TRF image.
    let mut commands = preamble.to_vec();
    commands.extend([(load, stack(GO_GEMV[0])), (load, stack(GO_GEMV[1]))]);
    for index in 0..4_u32 { commands.push((load, stack(GO_TRF + 8 * index))); }
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))?;

    // Input rows. A slice of at most 2·G_PAIRS rows takes one batch a row:
    // the input row into the TRF, every EXEC pair and the gather.
    let setsfr = TucCommand::registers(2, [0; 4], false)?;
    let input_commands = [(dma, slots(GS_INPUT)), (wait_dma, empty),
        (TucCommand::execute(true, 0, 0x141), empty), (TucCommand::wait(true, 0, 0), empty)];
    let mut exec_commands = Vec::new();
    for group in 0..G_PAIRS as u32 {
        let context = u64::from(group % 2);
        exec_commands.extend([
            (setsfr, [TucOperand::Stack(GO_EXEC + 16 * group),
                imm((4 << 32) | (0xff_1018 + (context << 11))), imm(0), imm(0)]),
            (setsfr, [TucOperand::Stack(GO_EXEC + 16 * group + 8),
                imm((4 << 32) | (0xff_1108 + (context << 11))), imm(0), imm(0)]),
            (TucCommand::execute(false, context as u8, 0x27), empty),
            (TucCommand::wait(false, 0, context as u16), empty),
        ]);
    }
    let gather_commands = [(dma, slots(GS_GATHER)), (wait_dma, empty)];
    let mut row_batch = preamble.to_vec();
    row_batch.extend(input_commands);
    row_batch.extend(exec_commands.iter().copied());
    row_batch.extend(gather_commands);
    let mut input_batch = preamble.to_vec();
    input_batch.extend(input_commands);
    let mut exec_batch = preamble.to_vec();
    exec_batch.extend(exec_commands.iter().copied());
    let gather_batch = gather_commands;
    let output_batch = [(dma, slots(GS_Y)), (wait_dma, empty)];
    // GO_EXEC for the pairs from row X1: fetch ROW_SRAM + row·2K, commit
    // G_COMMIT_SRAM + row·8. Uses X3..X6.
    let exec_bases = |a: &mut RngdAssembler| -> Result<(), String> {
        a.load(Width::Dword, 3, 31, L_K)?;
        a.lsl_imm64(3, 3, 1)?;
        for group in 0..G_PAIRS as u32 {
            a.add_imm64(4, 1, (2 * group) as u16)?;
            a.mul_reg64(5, 4, 3)?;
            a.mov_imm64(6, ROW_SRAM)?;
            a.add_reg64(5, 5, 6)?;
            a.store(Width::Dword, 5, 31, GO_EXEC + 16 * group)?;
            a.lsl_imm64(5, 4, 3)?;
            a.mov_imm64(6, G_COMMIT_SRAM)?;
            a.add_reg64(5, 5, 6)?;
            a.store(Width::Dword, 5, 31, GO_EXEC + 16 * group + 8)?;
        }
        Ok(())
    };
    a.mov_imm64(1, 0)?;
    exec_bases(&mut a)?;
    a.store(Width::Dword, 31, 31, G_ROW)?;
    let (next_row, rows_done, wide, gathered) = (a.label(), a.label(), a.label(), a.label());
    a.bind(next_row)?;
    a.load(Width::Dword, 1, 31, G_ROW)?;
    a.load(Width::Dword, 2, 31, G_M)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, rows_done)?;
    for pe in 0..pes { gemv_row_descriptors(&mut a, pe)?; }
    // The cells' stage lines leave the cache before the gather writes them.
    region(&mut a, 22, R_STAGE)?;
    a.load(Width::Dword, 23, 31, L_N)?;
    a.lsl_imm64(23, 23, 3)?;
    maintain(&mut a, 22, 23, true)?;
    a.load(Width::Dword, 1, 31, G_RS)?;
    a.cmp_imm64(1, (2 * G_PAIRS) as u16)?;
    a.b_cond(Condition::Hi, wide)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&row_batch, 11, [12, 13, 14, 15], Some(stalled))?;
    a.b(gathered)?;
    // Wider slices: the input batch, EXEC batches of 2·G_PAIRS rows, the
    // gather batch.
    a.bind(wide)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&input_batch, 11, [12, 13, 14, 15], Some(stalled))?;
    a.store(Width::Dword, 31, 31, G_PAIR)?;
    let (next_batch, batches_done) = (a.label(), a.label());
    a.bind(next_batch)?;
    a.load(Width::Dword, 1, 31, G_PAIR)?;
    a.load(Width::Dword, 2, 31, G_RS)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, batches_done)?;
    exec_bases(&mut a)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&exec_batch, 11, [12, 13, 14, 15], Some(stalled))?;
    a.load(Width::Dword, 1, 31, G_PAIR)?;
    a.add_imm64(1, 1, (2 * G_PAIRS) as u16)?;
    a.store(Width::Dword, 1, 31, G_PAIR)?;
    a.b(next_batch)?;
    a.bind(batches_done)?;
    a.mov_imm64(1, 0)?;
    exec_bases(&mut a)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&gather_batch, 11, [12, 13, 14, 15], Some(stalled))?;
    a.bind(gathered)?;
    // Pack: the first word of every cell, four cells a step (N % 8 = 0).
    region(&mut a, 1, R_STAGE)?;
    a.load(Width::Dword, 3, 31, L_N)?;
    a.lsl_imm64(2, 3, 3)?;
    a.add_reg64(2, 1, 2)?;
    a.mov_reg64(24, 2)?;
    a.lsr_imm64(3, 3, 2)?;
    let pack = a.label();
    a.bind(pack)?;
    a.emit_word(0x4cdf_8820); // ld2 {v0.4s, v1.4s}, [x1], #32
    a.emit_word(0x4c9f_7840); // st1 {v0.4s}, [x2], #16
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, pack)?;
    a.load(Width::Dword, 23, 31, L_N)?;
    a.lsl_imm64(23, 23, 2)?;
    maintain(&mut a, 24, 23, false)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&output_batch, 11, [12, 13, 14, 15], Some(stalled))?;
    a.load(Width::Dword, 1, 31, G_ROW)?;
    a.add_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, G_ROW)?;
    a.b(next_row)?;
    a.bind(rows_done)?;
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
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(G_FRAME)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// Append an embedded callable at `entry` on a 256-byte boundary.
pub(crate) fn append_callable(a: &mut RngdAssembler, entry: Label, task: &NativeDeviceTask)
    -> Result<(), String>
{
    while a.word_count() % 64 != 0 { a.emit_word(0xd503_201f); }
    a.bind(entry)?;
    for word in task.bytes.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(())
}

/// The device body of `mxfp4_project` over `plan.pes` fused PEs: X' takes
/// the input row and zero columns up to Kp, then each chunk of output rows
/// runs the embedded dequantization into W' and the embedded matrix body.
pub fn emit_project(arguments: ProjectArguments, plan: &ProjectPlan, workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    let pes = plan.pes;
    if pes == 0 || pes > MAX_PES { return Err(String::from("MXFP4 projection PE count")); }
    if plan.chunk_rows == 0 || plan.chunk_rows % 4 != 0 || plan.chunk_rows > 0xffff {
        return Err(String::from("MXFP4 projection chunk needs whole groups of four rows"));
    }
    let widest = plan.widest();
    let x_guest = workspace;
    let w_guest = workspace + round256(2 * widest);
    let m_guest = w_guest + round256(plan.chunk_rows * 2 * widest);
    let widths = plan.widths();
    let matrix = native_matmul::emit_callable_planned(MatmulArguments { input: 0, weights: 1,
        output: 2, rows: 3, outputs: 4, columns: 5, input_stride: None, weight_stride: None },
        &widths, m_guest, &[], MatrixOutput::F32, plan.matmul_plan())?;
    let dequantize = emit_dequantize(pes)?;

    let mut a = RngdAssembler::new();
    let (copy_entry, matrix_entry, dequantize_entry) = (a.label(), a.label(), a.label());
    let (core, returned, finished) = (a.label(), a.label(), a.label());
    a.reserve_stack(PROJECT_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [(arguments.input, P_INPUT), (arguments.blocks, P_BLOCKS),
        (arguments.scales, P_SCALES), (arguments.table, P_TABLE), (arguments.output, P_OUTPUT)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    for (slot, local) in [(arguments.output, P_OUT_GUEST), (arguments.blocks, P_BLOCKS_GUEST),
        (arguments.scales, P_SCALES_GUEST), (arguments.outputs, P_N), (arguments.columns, P_K),
        (arguments.pitch, P_PITCH)] {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    // Device form: N a nonzero multiple of 4, K a compiled width with
    // K % 64 = 0, pitch ≥ 1, FP32 output on a 4-byte boundary. The
    // dequantization checks the planes.
    a.load(Width::Dword, 1, 31, P_N)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.mov_imm64(2, 3)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, core)?;
    a.load(Width::Dword, 1, 31, P_PITCH)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, core)?;
    a.load(Width::Dword, 1, 31, P_OUTPUT)?;
    a.mov_imm64(2, 3)?;
    a.and_reg64(2, 1, 2)?;
    a.cmp_imm64(2, 0)?;
    a.b_cond(Condition::Ne, core)?;
    a.load(Width::Dword, 1, 31, P_K)?;
    let width_known = a.label();
    for &columns in &plan.columns {
        if columns % 64 != 0 { continue; }
        let next = a.label();
        a.mov_imm64(2, columns)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Ne, next)?;
        a.mov_imm64(3, padded_columns(columns))?;
        a.b(width_known)?;
        a.bind(next)?;
    }
    a.b(core)?;
    a.bind(width_known)?;
    a.store(Width::Dword, 3, 31, P_KP)?;
    // X' = the input row and zero columns up to Kp.
    a.mov_imm64(9, x_guest)?;
    a.add_reg64(9, 20, 9)?;
    a.load(Width::Dword, 10, 31, P_INPUT)?;
    a.load(Width::Dword, 11, 31, P_K)?;
    a.lsl_imm64(11, 11, 1)?;
    crate::compiler::native_core::call_copy(&mut a, copy_entry)?;
    a.load(Width::Dword, 1, 31, P_KP)?;
    a.lsl_imm64(1, 1, 1)?;
    a.load(Width::Dword, 2, 31, P_K)?;
    a.lsl_imm64(2, 2, 1)?;
    let (zero_x, zeroed_x) = (a.label(), a.label());
    a.bind(zero_x)?;
    a.cmp_reg64(2, 1)?;
    a.b_cond(Condition::Cs, zeroed_x)?;
    a.mov_imm64(3, x_guest)?;
    a.add_reg64(3, 20, 3)?;
    a.add_reg64(3, 3, 2)?;
    a.store(Width::Dword, 31, 3, 0)?;
    a.add_imm64(2, 2, 8)?;
    a.b(zero_x)?;
    a.bind(zeroed_x)?;
    a.mov_imm64(1, x_guest)?;
    a.store(Width::Dword, 1, 31, RF)?;
    a.mov_imm64(1, w_guest)?;
    a.store(Width::Dword, 1, 31, RF + 8)?;
    a.store(Width::Dword, 1, 31, DQ + 40)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, RF + 24)?;
    a.load(Width::Dword, 1, 31, P_KP)?;
    a.store(Width::Dword, 1, 31, RF + 40)?;
    a.store(Width::Dword, 1, 31, DQ + 48)?;
    a.load(Width::Dword, 1, 31, P_K)?;
    a.store(Width::Dword, 1, 31, DQ + 24)?;
    a.load(Width::Dword, 1, 31, P_PITCH)?;
    a.store(Width::Dword, 1, 31, DQ + 32)?;
    a.store(Width::Dword, 31, 31, P_CHUNK0)?;

    let next_chunk = a.label();
    a.bind(next_chunk)?;
    a.load(Width::Dword, 1, 31, P_CHUNK0)?;
    a.load(Width::Dword, 2, 31, P_N)?;
    a.cmp_reg64(1, 2)?;
    a.b_cond(Condition::Cs, finished)?;
    a.sub_reg64(3, 2, 1)?;
    a.mov_imm64(4, plan.chunk_rows)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, P_CHUNK_ROWS)?;
    a.store(Width::Dword, 3, 31, DQ + 16)?;
    a.store(Width::Dword, 3, 31, RF + 32)?;
    // Planes from physical row CHUNK0 · pitch.
    a.load(Width::Dword, 2, 31, P_PITCH)?;
    a.mul_reg64(2, 1, 2)?;
    a.load(Width::Dword, 3, 31, P_K)?;
    a.lsr_imm64(4, 3, 1)?;
    a.mul_reg64(4, 2, 4)?;
    a.load(Width::Dword, 5, 31, P_BLOCKS_GUEST)?;
    a.add_reg64(4, 4, 5)?;
    a.store(Width::Dword, 4, 31, DQ)?;
    a.lsr_imm64(4, 3, 5)?;
    a.mul_reg64(4, 2, 4)?;
    a.load(Width::Dword, 5, 31, P_SCALES_GUEST)?;
    a.add_reg64(4, 4, 5)?;
    a.store(Width::Dword, 4, 31, DQ + 8)?;
    a.add_imm64(19, 31, DQ as u16)?;
    a.bl(dequantize_entry)?;
    a.load(Width::Dword, 19, 31, 0)?;
    let dequantized = a.label();
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Eq, dequantized)?;
    a.cmp_imm64(0, 1)?;
    a.b_cond(Condition::Eq, core)?;
    a.b(returned)?;
    a.bind(dequantized)?;
    // Y[chunk] = X' W'[chunk]^T through the matrix body.
    a.load(Width::Dword, 1, 31, P_CHUNK0)?;
    a.lsl_imm64(2, 1, 2)?;
    a.load(Width::Dword, 3, 31, P_OUT_GUEST)?;
    a.add_reg64(3, 3, 2)?;
    a.store(Width::Dword, 3, 31, RF + 16)?;
    a.add_imm64(19, 31, RF as u16)?;
    a.bl(matrix_entry)?;
    a.load(Width::Dword, 19, 31, 0)?;
    a.cmp_imm64(0, 0)?;
    a.b_cond(Condition::Ne, returned)?;
    a.load(Width::Dword, 1, 31, P_CHUNK0)?;
    a.load(Width::Dword, 2, 31, P_CHUNK_ROWS)?;
    a.add_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, P_CHUNK0)?;
    a.b(next_chunk)?;

    a.bind(core)?;
    emit_core_loop(&mut a, CoreFrame { rows: P_N, columns: P_K, pitch: P_PITCH,
        blocks: P_BLOCKS, scales: P_SCALES, input: P_INPUT, table: P_TABLE, output: P_OUTPUT })?;
    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(PROJECT_FRAME)?;
    a.ret(30)?;
    crate::compiler::native_core::append_copy(&mut a, copy_entry)?;
    append_callable(&mut a, dequantize_entry, &dequantize)?;
    append_callable(&mut a, matrix_entry, &matrix)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// Frame slots the core loop reads: extents, PE addresses of the operands.
#[derive(Clone, Copy)]
pub(crate) struct CoreFrame {
    pub rows: u32,
    pub columns: u32,
    pub pitch: u32,
    pub blocks: u32,
    pub scales: u32,
    pub input: u32,
    pub table: u32,
    pub output: u32,
}

/// The source loop: `sum += table[e·16 + code] · bf16(x)` in column order,
/// low nibble first, one FP32 product and one FP32 sum a column.
pub(crate) fn emit_core_loop(a: &mut RngdAssembler, frame: CoreFrame) -> Result<(), String> {
    let (row_loop, block_loop, pair_loop, row_done, done) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    a.load(Width::Dword, 21, 31, frame.rows)?;
    a.load(Width::Dword, 22, 31, frame.columns)?;
    a.lsr_imm64(23, 22, 5)?; // B
    a.lsr_imm64(24, 22, 1)?; // RB
    a.load(Width::Dword, 25, 31, frame.pitch)?;
    a.mov_imm64(26, 0)?; // row
    a.bind(row_loop)?;
    a.cmp_reg64(26, 21)?;
    a.b_cond(Condition::Cs, done)?;
    a.mul_reg64(1, 26, 25)?;
    a.mul_reg64(2, 1, 24)?;
    a.load(Width::Dword, 3, 31, frame.blocks)?;
    a.add_reg64(27, 3, 2)?; // codes of the row
    a.mul_reg64(2, 1, 23)?;
    a.load(Width::Dword, 3, 31, frame.scales)?;
    a.add_reg64(28, 3, 2)?; // exponents of the row
    a.load(Width::Dword, 29, 31, frame.input)?;
    a.emit_word(0x2f00_e400); // movi d0, #0 (sum)
    a.mov_imm64(1, 0)?; // block
    a.bind(block_loop)?;
    a.cmp_reg64(1, 23)?;
    a.b_cond(Condition::Cs, row_done)?;
    a.add_reg64(2, 28, 1)?;
    a.load(Width::Byte, 2, 2, 0)?;
    a.lsl_imm64(2, 2, 6)?;
    a.load(Width::Dword, 3, 31, frame.table)?;
    a.add_reg64(3, 3, 2)?; // 16 FP32 values of the exponent
    a.mov_imm64(4, 0)?; // pair
    a.bind(pair_loop)?;
    a.load(Width::Byte, 5, 27, 0)?;
    a.add_imm64(27, 27, 1)?;
    for nibble in 0..2 {
        if nibble == 0 { a.mov_imm64(6, 15)?; a.and_reg64(6, 5, 6)?; }
        else { a.lsr_imm64(6, 5, 4)?; }
        a.lsl_imm64(6, 6, 2)?;
        a.add_reg64(6, 3, 6)?;
        a.load_fp32(1, 6, 0)?;
        a.load(Width::Half, 7, 29, 0)?;
        a.add_imm64(29, 29, 2)?;
        a.lsl_imm64(7, 7, 16)?;
        a.fmov_s_from_w(2, 7)?;
        a.fmul_s(1, 1, 2)?;
        a.fadd_s(0, 0, 1)?;
    }
    a.add_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 16)?;
    a.b_cond(Condition::Ne, pair_loop)?;
    a.add_imm64(1, 1, 1)?;
    a.b(block_loop)?;
    a.bind(row_done)?;
    a.load(Width::Dword, 2, 31, frame.output)?;
    a.lsl_imm64(3, 26, 2)?;
    a.add_reg64(2, 2, 3)?;
    a.store_fp32(0, 2, 0)?;
    a.add_imm64(26, 26, 1)?;
    a.b(row_loop)?;
    a.bind(done)?;
    Ok(())
}

/// The body of `mxfp4_table(table)`: the 16 KiB source table, computed at
/// compile time through the same published decoder, copied in place.
pub fn emit_table(table: u32) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let (skip, copy_entry) = (a.label(), a.label());
    a.b(skip)?;
    let data = a.append_data_aligned(&source_table()?, 256)?;
    a.bind(skip)?;
    a.reserve_stack(TABLE_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.load(Width::Dword, 9, 19, table * 8)?;
    a.add_reg64(9, 20, 9)?;
    a.adr(10, data)?;
    a.mov_imm64(11, (TABLE_ENTRIES * 4) as u64)?;
    crate::compiler::native_core::call_copy(&mut a, copy_entry)?;
    a.mov_imm64(0, 0)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(TABLE_FRAME)?;
    a.ret(30)?;
    crate::compiler::native_core::append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaf { Table, Project }

/// The source table case: a zero-filled table argument takes the 4096 FP32
/// values of the published decoder.
fn table_case(probe: &mut Probe, record: u32) -> Option<bool> {
    let expected = source_table().ok()?;
    let table = probe.place(&vec![0_u8; expected.len()]).ok()?;
    probe.call(record, &[table])?;
    Some(probe.read(table, expected.len()).ok()? == expected)
}

/// The projection case: six rows of K 64 at pitch 2 over random codes and
/// exponents near 127 take the source's column-order FP32 sums bit for bit.
fn project_case(probe: &mut Probe, record: u32) -> Option<bool> {
    let (rows, columns, pitch) = (6_usize, 64_usize, 2_usize);
    let mut generator = Generator::new(0x6d78_6670_3400 + record as u64);
    let table = f32_values(&source_table().ok()?);
    let codes = (0..rows * pitch * columns / 2).map(|_| generator.below(256) as u8).collect::<Vec<_>>();
    let exponents = (0..rows * pitch * columns / 32).map(|_| 120 + generator.below(14) as u8)
        .collect::<Vec<_>>();
    let input = (0..columns).map(|_| bf16_bits(generator.unit())).collect::<Vec<_>>();
    let mut expected = Vec::with_capacity(rows);
    for row in 0..rows {
        let mut sum = 0.0_f32;
        for column in 0..columns {
            let byte = codes[row * pitch * columns / 2 + column / 2];
            let code = if column % 2 == 0 { byte & 15 } else { byte >> 4 };
            let exponent = exponents[row * pitch * columns / 32 + column / 32];
            sum += table[usize::from(exponent) * 16 + usize::from(code)] * bf16_value(input[column]);
        }
        expected.push(sum);
    }
    let input_bytes = input.iter().flat_map(|value| value.to_le_bytes()).collect::<Vec<_>>();
    let [x, w, s, t, y] = [&input_bytes[..], &codes, &exponents, &f32_bytes(&table),
        &vec![0_u8; rows * 4]].map(|bytes| probe.place(bytes));
    let (x, w, s, t, y) = (x.ok()?, w.ok()?, s.ok()?, t.ok()?, y.ok()?);
    probe.call(record, &[x, w, s, t, y, rows as u64, columns as u64, pitch as u64])?;
    Some(probe.read(y, rows * 4).ok()? == f32_bytes(&expected))
}

/// The MXFP4 records of a closure, each selected by its case.
fn leaves(context: &LeafContext<'_>) -> Vec<(u32, Leaf)> {
    find_leaves(context.image, context.polyasm_bytes, context.closure)
}

/// The `mxfp4_project` records of a closure, selected by [`project_case`].
pub fn find_projects(image: &polytime::RuntimeImage, polyasm: &[u8], closure: &[u32]) -> Vec<u32> {
    find_leaves(image, polyasm, closure).into_iter()
        .filter_map(|(record, leaf)| (leaf == Leaf::Project).then_some(record)).collect()
}

fn find_leaves(image: &polytime::RuntimeImage, polyasm: &[u8], closure: &[u32]) -> Vec<(u32, Leaf)> {
    let polyasm = std::sync::Arc::new(polyasm.to_vec());
    let mut found = Vec::new();
    for &record in closure {
        let Some(signature) = signature(image, record) else { continue };
        if signature.floats != 0 || signature.returns != 0 { continue; }
        let opcodes = reached_opcodes(image, record);
        let arithmetic = opcodes.contains(&Opcode::Fmul32) && !opcodes.contains(&Opcode::Fexp32)
            && !opcodes.contains(&Opcode::Fsqrt32);
        if !arithmetic { continue; }
        let leaf = match signature.integers {
            1 if run_case(&polyasm, CASE_LIMIT, move |probe| table_case(probe, record)) => Leaf::Table,
            8 if opcodes.contains(&Opcode::Fadd32)
                && run_case(&polyasm, CASE_LIMIT, move |probe| project_case(probe, record)) => Leaf::Project,
            _ => continue,
        };
        found.push((record, leaf));
    }
    found
}

/// Leaf lowering of the MXFP4 records of each marked closure, selected by
/// [`table_case`] and [`project_case`] on the interpreter. A stage's
/// optional `mxfp4` object names `columns` (K widths), `chunk_rows` and
/// `pes`; the K widths come from the stage, and the chunk and the PE group
/// default to 3072 rows over the four-PE group.
#[derive(Clone, Debug, Default)]
pub struct Mxfp4Leaves;

fn stage_plan(stage: &serde_json::Value) -> ProjectPlan {
    let mut plan = ProjectPlan::default();
    let Some(object) = stage.get("mxfp4") else { return plan };
    if let Some(columns) = object.get("columns").and_then(|value| value.as_array()) {
        let widths = columns.iter().filter_map(|value| value.as_u64()).collect::<Vec<_>>();
        if !widths.is_empty() { plan.columns = widths; }
    }
    if let Some(rows) = object.get("chunk_rows").and_then(|value| value.as_u64()) {
        plan.chunk_rows = rows;
    }
    if let Some(pes) = object.get("pes").and_then(|value| value.as_u64()) {
        plan.pes = pes as usize;
    }
    plan
}

impl LeafLowering for Mxfp4Leaves {
    fn name(&self) -> &str { "MXFP4 projection" }

    fn stage_key(&self) -> Option<&str> { Some("mxfp4") }

    fn lower(&self, context: &LeafContext<'_>) -> Result<LeafLowered, String> {
        let plan = stage_plan(context.stage);
        if plan.columns.is_empty() {
            return Err(String::from("an mxfp4 stage names the K widths of its projections (mxfp4.columns)"));
        }
        let mut bodies = Vec::new();
        let mut workspace_bytes = 0;
        for (record, leaf) in leaves(context) {
            match leaf {
                Leaf::Table => bodies.push(LeafBody { record, task: emit_table(0)?,
                    native_stack_bytes: TABLE_FRAME as usize + crate::compiler::native_copy::STACK_BYTES + 64 }),
                Leaf::Project => {
                    let task = emit_project(ProjectArguments::SOURCE, &plan,
                        context.workspace_offset)?;
                    workspace_bytes = plan.workspace_bytes()?;
                    bodies.push(LeafBody { record, task, native_stack_bytes: plan.stack_bytes() });
                }
            }
        }
        Ok(LeafLowered { bodies, workspace_bytes })
    }
}
