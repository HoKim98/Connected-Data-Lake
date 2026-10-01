//! Elementwise arrays streamed through the vector units of a fused PE group.
//!
//! Every slice holds a contiguous run of each operand in its SRAM, and one
//! fetch → vector → commit pass per run writes the slice's results back to
//! back. The runs cover whole 128-element units; the remaining elements take
//! the core SIMD body of [`crate::native_core`].
//!
//! SiLU: each FP32 flit enters the FPU sigmoid and a register-file ring
//! (SplitLayer writer); Mul0 multiplies the sigmoid by the ring copy and
//! Commit rounds the product to BF16. The split layer hands the ring to its
//! reader in write order, so reader and writer share one index sequence.
//!
//! Binary operations: the fetch alternates 16-flit chunks of the two runs.
//! The branch unit's count mode tags each chunk with its branch: the first
//! chunk's flits write the operand register file of the arithmetic unit
//! (FMA for the BF16 product, Clip Add for the sum), the second chunk's
//! flits read it back as the other operand, and compaction keeps the
//! results alone. The FP32 + BF16 sum first widens the BF16 run to FP32 in
//! SRAM with a pass-through Main, so both alternating runs share the FP32
//! fetch format.

use crate::{device::{NativeDeviceTask, sram_page_table},
    isa::{Condition, MainSfrImage, RngdAssembler, TucCommand, TucOperand, Width}};

/// Streamed elementwise operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// `bf16(x · 1/(1 + exp(-x)))` of FP32 `x`.
    SiluF32ToBf16,
    /// `bf16(a · b)` of BF16 `a` and `b`.
    MulBf16,
    /// `bf16(a + b)` of FP32 `a` and BF16 `b`.
    AddF32Bf16ToBf16,
}

/// Integer argument slots: inputs in call order, output, length.
#[derive(Clone, Copy, Debug)]
pub struct StreamArguments {
    pub inputs: [Option<u32>; 2],
    pub output: u32,
    pub length: u32,
}

/// Branch unit count mode: the branch ID advances every 16 operands.
const BRANCH_COUNT16: u64 = 0x1000_0002;
/// Flits of one 128-element BF16 chunk.
const CHUNK_FLITS: u16 = 16;

impl Stream {
    /// The stream of a core elementwise operation over HBM arrays.
    pub fn for_elementwise(operation: crate::native_core::Elementwise) -> Option<Self> {
        use crate::native_core::Elementwise;
        match operation {
            Elementwise::SiluF32ToBf16 => Some(Self::SiluF32ToBf16),
            Elementwise::MulBf16 => Some(Self::MulBf16),
            Elementwise::AddF32Bf16ToBf16 => Some(Self::AddF32Bf16ToBf16),
            _ => None,
        }
    }

    fn input_count(self) -> usize {
        match self { Self::SiluF32ToBf16 => 1, Self::MulBf16 | Self::AddF32Bf16ToBf16 => 2 }
    }
    /// Element bytes of input `input`.
    fn element(self, input: usize) -> u64 {
        match (self, input) {
            (Self::SiluF32ToBf16, _) | (Self::AddF32Bf16ToBf16, 0) => 4,
            _ => 2,
        }
    }
    /// log2 of the elements of one unit: one 256-byte BF16 output fragment.
    fn unit_shift(self) -> u8 { 7 }
    /// Slice SRAM offsets of the operand runs.
    fn input_sram(self, input: usize) -> u32 {
        match self {
            Self::SiluF32ToBf16 => 0,
            Self::MulBf16 => input as u32 * 0x2_0000,
            Self::AddF32Bf16ToBf16 => input as u32 * 0x4_0000,
        }
    }
    /// FP32 copy of the BF16 run of the sum.
    fn widened_sram(self) -> u32 { 0x2_0000 }
    fn output_sram(self) -> u32 {
        match self { Self::AddF32Bf16ToBf16 => 0x5_0000, _ => 0x4_0000 }
    }
    /// Units per slice and pass: every run fits its SRAM area.
    fn max_units(self) -> u64 {
        match self { Self::AddF32Bf16ToBf16 => 256, _ => 512 }
    }
    fn core(self) -> crate::native_core::Elementwise {
        match self {
            Self::SiluF32ToBf16 => crate::native_core::Elementwise::SiluF32ToBf16,
            Self::MulBf16 => crate::native_core::Elementwise::MulBf16,
            Self::AddF32Bf16ToBf16 => crate::native_core::Elementwise::AddF32Bf16ToBf16,
        }
    }
    /// Main images of one pass, executed in order.
    fn main_count(self) -> usize {
        match self { Self::AddF32Bf16ToBf16 => 2, _ => 1 }
    }
    /// Main `+0x230` branch word the batch writes after the image of Main `main`.
    fn branch(self, main: usize) -> Option<u64> {
        match (self, main) {
            (Self::MulBf16, 0) | (Self::AddF32Bf16ToBf16, 1) => Some(BRANCH_COUNT16),
            _ => None,
        }
    }
}

const SLICES: u64 = 64;
const MAX_PES: usize = 4;
const SLICE_WINDOW: u64 = 0x1000_0000;
const SLICE_STRIDE: u64 = 0x40_0000;
const EMPTY_SLOT: u64 = 0xffff_ffff;
const FRAGMENT: u64 = 256;
/// SiLU register-file ring: 64 entries of four FP32 lanes.
const RING: u64 = 64;

// Frame words after the saved X19..X30.
const INPUTS: [u32; 2] = [96, 104];
const OUT: u32 = 112;
const LEFT: u32 = 120;
const WINDOW: u32 = 128;
const UNITS: u32 = 136;
const PES: u32 = 144;
const REGION: u32 = 152;
const SL_IN: [u32; 2] = [160, 192];
const SL_OUT: u32 = 224;
/// Slices of each PE in the pass: 64, or one per unit of a short array.
const PASS_SLICES: u32 = 256;
const LOCALS: u32 = 272;
// Region offsets (256-byte aligned region).
const R_IN: [u64; 2] = [0, 1024];
const R_OUT: u64 = 2048;
const R_MAIN: u64 = 3072;
/// Byte step between the Main copies of one pass.
const MAIN_STEP: u64 = 1344;
const R_ARGS: u64 = 5888;
const REGION_BYTES: u32 = 6400;
const FRAME: u32 = LOCALS + 256 + REGION_BYTES;
const MAIN_BYTES: u64 = 1320;
/// The core body reads its FP32 scalar word at byte 256 of the table.
const ARG_SCALAR: u32 = 256;
/// Stall record in the lead PE's IPC queue area that the host reads.
const STALL_RECORD: u64 = 0x40_ffe0;

pub const STACK_BYTES: usize = FRAME as usize + crate::native_core::STACK_BYTES + 64;

fn common_main(main: &mut MainSfrImage) -> Result<(), String> {
    main.set_u32(0x0c, 0x80)?;
    for offset in 0x10..0x18 { main.set_u8(offset, 0xff)?; }
    for axis in 0..8 {
        main.set_u16(0x20 + axis * 2, 1)?;
        main.set_u16(0x110 + axis * 2, 1)?;
    }
    main.set_u8(0x59, 8)?;
    main.set_u8(0x5c, 1)?;
    main.set_u8(0x80, 10)?;
    main.set_i32(0x120, 16)?;
    for offset in 0x140..0x160 { main.set_u8(offset, 0xff)?; }
    // Vector route: IO ← VAU, Arithmetic ← DataPath.
    main.set_u16(0x160, 0x1005)?;
    main.set_u8(0x164, 0xff)?;
    main.set_u32(0x1c8, 0x0005_0000)?;
    main.set_u32(0x250, 0x0060_0000)?;
    main.set_u32(0x2d0, 0x0005_0000)?;
    main.set_u8(0x3f2, 1)?;
    main.set_u8(0x3f3, 1)?;
    main.set_u32(0x3f8, 0x4000)?;
    main.set_u8(0x454, 0x23)?; // reader 4: OperandRead, access unit 2
    main.set_u8(0x455, 0x02)?; // writer 5: OperandWrite
    for indexer in [0x4e8_usize, 0x508] {
        for axis in 0..8 { main.set_u16(indexer + axis * 2, 1)?; }
        main.set_u16(indexer + 16, 16)?;
    }
    Ok(())
}

/// Arithmetic unit of an alternating-run Main.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pair {
    /// FMA MulF: `a · b`.
    Mul,
    /// Clip AddF: `a + b`.
    Add,
}

/// Pass-through Main: the BF16 run at `source` widens to FP32 at fetch and
/// Commit stores it at `target` as 32-byte FP32 packets.
fn widen_main(source: u32, target: u32) -> Result<MainSfrImage, String> {
    let mut main = MainSfrImage::zeroed();
    common_main(&mut main)?;
    main.set_u32(0x0c, 0x0008_0080)?;
    main.set_u32(0x18, source)?;
    main.set_u8(0x1c, 16)?;
    main.set_i32(0x30, 16)?;
    main.set_i32(0x34, 16)?;
    main.set_u16(0x54, 4)?;
    main.set_u32(0x108, target)?;
    main.set_u8(0x10c, 32)?;
    main.set_u8(0x10d, 32)?;
    main.set_i32(0x120, 32)?;
    main.set_u32(0x338, 0x0060_0000)?;
    // No register-file operand.
    main.set_u8(0x454, 0)?;
    main.set_u8(0x455, 0)?;
    Ok(main)
}

/// Alternating-run Main: chunks of 16 flits from the runs at `first` and
/// `second` (FP32 32-byte flits when `fp32`, else BF16 16-byte flits
/// widened at fetch) enter `pair` in turn; the result rounds to BF16 and
/// Commit stores it at `target` as 16-byte packets.
fn pair_main(pair: Pair, fp32: bool, first: u32, second: u32, target: u32)
    -> Result<MainSfrImage, String>
{
    let mut main = MainSfrImage::zeroed();
    common_main(&mut main)?;
    let flit: i32 = if fp32 { 32 } else { 16 };
    if !fp32 { main.set_u32(0x0c, 0x0008_0080)?; }
    main.set_u32(0x18, first)?;
    main.set_u8(0x1c, flit as u8)?;
    main.set_u16(0x22, CHUNK_FLITS)?;
    main.set_u16(0x24, 2)?;
    main.set_i32(0x30, flit)?;
    main.set_i32(0x34, flit)?;
    main.set_i32(0x38, second as i32 - first as i32)?;
    main.set_i32(0x3c, flit * i32::from(CHUNK_FLITS))?;
    main.set_u16(0x54, (flit / 4) as u16)?;
    main.set_u32(0x108, target)?;
    main.set_u8(0x10c, 16)?;
    main.set_u8(0x10d, 16)?;
    // Compaction keeps branch-1 flits (ID 8, mask 8); cast to BF16.
    main.set_u16(0x1c0, 0x8821)?;
    main.set_u16(0x1c2, 0x0016)?;
    main.set_u32(0x230, BRANCH_COUNT16 as u32)?;
    main.set_u16(0x24e, 0x8002)?;
    match pair {
        Pair::Mul => {
            // IO → FMA → IO; FMA MulF with the register-file operand under
            // the ID-8 condition. One flit is two 16-byte accesses.
            main.set_u32(0x338, 0x0010_0006)?;
            main.set_u32(0x340, 0x0002_0023)?;
            main.set_u32(0x344, 0x0088_0000)?;
            main.set_u8(0x44c, 0x0a)?; // reader 4: FpFma
            main.set_u8(0x44d, 0x0a)?; // writer 5: FpFma
            for indexer in [0x4e8_usize, 0x508] {
                main.set_u16(indexer, 2 * CHUNK_FLITS)?;
            }
        }
        Pair::Add => {
            // FP stage passes through; Clip Add sums the flit with the
            // register-file operand under the ID-8 condition. One flit is
            // one 32-byte access.
            main.set_u32(0x338, 0x0060_0000)?;
            main.set_u32(0x3f8, 0x1004)?;
            main.set_u32(0x400, 0x0002_0023)?;
            main.set_u32(0x404, 0x0088_0000)?;
            main.set_u8(0x44c, 0x10)?; // reader 4: ClipAdd
            main.set_u8(0x44d, 0x10)?; // writer 5: ClipAdd
            for indexer in [0x4e8_usize, 0x508] {
                main.set_u16(indexer, CHUNK_FLITS)?;
                main.set_u16(indexer + 16, 32)?;
            }
        }
    }
    Ok(main)
}

/// The SiLU Main: FP32 flits through the FPU sigmoid and the Mul0 ring.
fn silu_main(stream: Stream) -> Result<MainSfrImage, String> {
    let mut main = MainSfrImage::zeroed();
    common_main(&mut main)?;
    main.set_u16(0x24e, 0xf001)?;
    main.set_u32(0x380, 0x0001_0021)?;
    main.set_u32(0x384, 0x00f0_0000)?;
    main.set_u8(0x44c, 0x0d)?; // reader 4: FpMul0
    main.set_u8(0x44d, 0x13)?; // writer 5: SplitLayer
    // 32-byte FP32 flits; Commit rounds each to a 16-byte BF16 packet.
    main.set_u32(0x18, stream.input_sram(0))?;
    main.set_u8(0x1c, 32)?;
    main.set_i32(0x30, 32)?;
    main.set_i32(0x34, 32)?;
    main.set_u16(0x54, 8)?;
    main.set_u8(0x100, 1)?;
    main.set_u32(0x108, stream.output_sram())?;
    main.set_u8(0x10c, 32)?;
    main.set_u8(0x10d, 16)?;
    // IO → FPU (sigmoid, mode 6) → Mul0 (× ring operand) → IO.
    main.set_u32(0x338, 0x0040_2060)?;
    main.set_u32(0x360, 0xf000_0106)?;
    for indexer in [0x4e8_usize, 0x508] { main.set_u16(indexer, RING as u16)?; }
    Ok(main)
}

/// Route-10 Main template `index` of `stream`; [`patch`] sets its per-pass counts.
fn main_template(stream: Stream, index: usize) -> Result<MainSfrImage, String> {
    match (stream, index) {
        (Stream::SiluF32ToBf16, _) => silu_main(stream),
        (Stream::MulBf16, _) => pair_main(Pair::Mul, false, stream.input_sram(0),
            stream.input_sram(1), stream.output_sram()),
        (Stream::AddF32Bf16ToBf16, 0) => widen_main(stream.input_sram(1), stream.widened_sram()),
        (Stream::AddF32Bf16ToBf16, _) => pair_main(Pair::Add, true, stream.input_sram(0),
            stream.widened_sram(), stream.output_sram()),
    }
}

/// Widen Main counts for X3 units. Uses X5.
fn widen_patch(a: &mut RngdAssembler) -> Result<(), String> {
    // 16 BF16 flits in and 16 FP32 packets out per unit.
    a.lsl_imm64(5, 3, 4)?;
    a.store(Width::Half, 5, 23, 0x22)?;
    a.store(Width::Word, 5, 23, 0x50)?;
    a.store(Width::Half, 5, 23, 0x110)
}

/// Alternating-run Main counts for X3 units (chunks). Uses X5.
fn pair_patch(a: &mut RngdAssembler) -> Result<(), String> {
    // 32 flits fetched and 16 packets committed per chunk.
    a.store(Width::Half, 3, 23, 0x26)?;
    a.lsl_imm64(5, 3, 5)?;
    a.store(Width::Word, 5, 23, 0x50)?;
    a.lsl_imm64(5, 3, 4)?;
    a.store(Width::Half, 5, 23, 0x110)?;
    for offset in [0x4ea_u32, 0x50a] { a.store(Width::Half, 3, 23, offset)?; }
    Ok(())
}

/// Patch Main copy `index` at X23 for X3 units per slice. Uses X5, X6.
fn patch(a: &mut RngdAssembler, stream: Stream, index: usize) -> Result<(), String> {
    match (stream, index) {
        (Stream::SiluF32ToBf16, _) => {
            // F = 16·units flits; F commits; ring turns ceil(2F / 64).
            a.lsl_imm64(5, 3, 4)?;
            a.store(Width::Half, 5, 23, 0x22)?;
            a.store(Width::Word, 5, 23, 0x50)?;
            a.store(Width::Half, 5, 23, 0x110)?;
            a.lsl_imm64(6, 5, 1)?;
            a.add_imm64(6, 6, (RING - 1) as u16)?;
            a.lsr_imm64(6, 6, 6)?;
            for offset in [0x4ea_u32, 0x50a] { a.store(Width::Half, 6, 23, offset)?; }
            Ok(())
        }
        (Stream::AddF32Bf16ToBf16, 0) => widen_patch(a),
        _ => pair_patch(a),
    }
}

/// X{dst} = region base + OFFSET. Uses X10.
fn region(a: &mut RngdAssembler, dst: u8, offset: u64) -> Result<(), String> {
    a.load(Width::Dword, dst, 31, REGION)?;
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
    let next = a.label();
    let done = a.label();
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

/// Write one run descriptor at X22 over the pass's slices (frame word
/// PASS_SLICES): X1 source, X2 destination, X3 source slice stride, X4
/// destination slice stride, X5 256-byte fragments per slice. Uses X6, X7.
fn run_descriptor(a: &mut RngdAssembler) -> Result<(), String> {
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, 22, offset)?;
    }
    a.store(Width::Dword, 1, 22, 0x10)?;
    a.store(Width::Dword, 2, 22, 0x18)?;
    a.mov_imm64(6, 1)?;
    a.load(Width::Dword, 7, 31, PASS_SLICES)?;
    for base in [0x20_u32, 0x50] {
        for axis in 0..8 {
            let register = match axis { 1 => 5, 2 => 7, _ => 6 };
            a.store(Width::Half, register, 22, base + 2 * axis)?;
        }
    }
    a.mov_imm64(6, FRAGMENT)?;
    for base in [0x30_u32, 0x60] {
        a.store(Width::Word, 6, 22, base)?;
        a.store(Width::Word, 6, 22, base + 4)?;
    }
    a.store(Width::Word, 3, 22, 0x38)?;
    a.store(Width::Word, 4, 22, 0x68)
}

/// Rebase a lead SCM address into the lead PE window for fused PE `pe`.
fn globalize(a: &mut RngdAssembler, register: u8, pe: usize) -> Result<(), String> {
    if pe == 0 { return Ok(()); }
    a.load(Width::Dword, 10, 31, WINDOW)?;
    a.add_reg64(register, register, 10)
}

/// Store the descriptor at X22 (after cleaning it) in slot table TABLE for PE `pe`.
fn publish_slot(a: &mut RngdAssembler, table: u32, pe: usize) -> Result<(), String> {
    clean(a, 22, 256)?;
    globalize(a, 22, pe)?;
    a.store(Width::Dword, 22, 31, table + 8 * pe as u32)
}

/// The streamed body of a core elementwise operation over integer slots
/// `lhs`, `rhs` (unused by SiLU), `output` and `length`.
pub fn emit_elementwise(operation: crate::native_core::Elementwise, lhs: u32, rhs: u32,
    output: u32, length: u32, pes: usize) -> Result<NativeDeviceTask, String>
{
    let stream = Stream::for_elementwise(operation).ok_or("elementwise operation without a stream")?;
    let rhs = (stream.input_count() == 2).then_some(rhs);
    emit(stream, StreamArguments { inputs: [Some(lhs), rhs], output, length }, pes)
}

/// The streamed body of `stream` over `pes` fused PEs.
pub fn emit(stream: Stream, arguments: StreamArguments, pes: usize)
    -> Result<NativeDeviceTask, String>
{
    if pes == 0 || pes > MAX_PES { return Err(String::from("stream PE count")); }
    let inputs = stream.input_count();
    let slots = arguments.inputs.iter().take(inputs).map(|slot| slot.ok_or("stream input slot"))
        .collect::<Result<Vec<_>, _>>()?;
    let core = crate::native_core::emit_elementwise(stream.core(),
        crate::native_core::ElementwiseArguments { left: 0,
            right: (inputs == 2).then_some(1), output: inputs as u32,
            length: inputs as u32 + 1, scalar: ARG_SCALAR })?;
    let mut a = RngdAssembler::new();
    let returned = a.label();
    let tail = a.label();
    let finished = a.label();
    let next_pass = a.label();
    let core_entry = a.label();
    let stalled = a.label();
    let skip = a.label();
    a.b(skip)?;
    let mut main_bytes = Vec::new();
    for index in 0..stream.main_count() {
        main_bytes.extend_from_slice(main_template(stream, index)?.bytes());
        main_bytes.resize(MAIN_STEP as usize * (index + 1), 0);
    }
    let main_data = a.append_data_aligned(&main_bytes, 16)?;
    let page_table = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(skip)?;

    a.reserve_stack(FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (&slot, &local) in slots.iter().zip(&INPUTS).chain([(&arguments.output, &OUT)]) {
        a.load(Width::Dword, 1, 19, slot * 8)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 19, arguments.length * 8)?;
    a.store(Width::Dword, 1, 31, LEFT)?;
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, REGION)?;
    // The DMA runs read and write HBM in 256-byte fragments: every array
    // starts on a 256-byte boundary in HBM. An output that starts after an
    // input's base inside it keeps the core's element order.
    a.load(Width::Dword, 2, 31, OUT)?;
    a.mov_imm64(3, 0x1_0000_0000)?;
    a.cmp_reg64(2, 3)?;
    a.b_cond(Condition::Cc, tail)?;
    a.mov_imm64(4, FRAGMENT - 1)?;
    a.and_reg64(5, 2, 4)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, tail)?;
    for (input_index, &local) in INPUTS.iter().take(inputs).enumerate() {
        let independent = a.label();
        a.load(Width::Dword, 1, 31, local)?;
        a.cmp_reg64(1, 3)?;
        a.b_cond(Condition::Cc, tail)?;
        a.and_reg64(5, 1, 4)?;
        a.cmp_imm64(5, 0)?;
        a.b_cond(Condition::Ne, tail)?;
        a.cmp_reg64(2, 1)?;
        a.b_cond(Condition::Ls, independent)?;
        a.load(Width::Dword, 5, 31, LEFT)?;
        a.mov_imm64(6, stream.element(input_index))?;
        a.mul_reg64(5, 5, 6)?;
        a.add_reg64(5, 1, 5)?;
        a.cmp_reg64(2, 5)?;
        a.b_cond(Condition::Cc, tail)?;
        a.bind(independent)?;
    }
    // Lead window of the fused PEs: ((([0xfffe0]+0x80)<<3) + ([0xfffe8]&3)) << 29.
    a.store(Width::Dword, 31, 31, WINDOW)?;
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
        a.store(Width::Dword, 2, 31, WINDOW)?;
    }
    a.adr(1, main_data)?;
    region(&mut a, 2, R_MAIN)?;
    a.mov_imm64(3, (MAIN_STEP * stream.main_count() as u64) / 8)?;
    let copy = a.label();
    a.bind(copy)?;
    a.load(Width::Dword, 4, 1, 0)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, copy)?;

    a.bind(next_pass)?;
    // Units left; a pass spans every PE's 64 slices, the lead's alone, or
    // one lead slice per unit when fewer than 64 units remain.
    a.load(Width::Dword, 1, 31, LEFT)?;
    a.lsr_imm64(1, 1, stream.unit_shift())?;
    let lead_only = a.label();
    let sized = a.label();
    let short = a.label();
    let counted = a.label();
    if pes > 1 {
        a.mov_imm64(2, SLICES * pes as u64)?;
        a.cmp_reg64(1, 2)?;
        a.b_cond(Condition::Cc, lead_only)?;
        a.udiv_reg64(3, 1, 2)?;
        a.mov_imm64(4, pes as u64)?;
        a.b(sized)?;
    }
    a.bind(lead_only)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, tail)?;
    a.cmp_imm64(1, SLICES as u16)?;
    a.b_cond(Condition::Cc, short)?;
    a.lsr_imm64(3, 1, 6)?;
    a.mov_imm64(4, 1)?;
    a.bind(sized)?;
    a.mov_imm64(2, stream.max_units())?;
    a.cmp_reg64(3, 2)?;
    a.csel64(3, 3, 2, Condition::Cc)?;
    a.mov_imm64(1, SLICES)?;
    a.b(counted)?;
    a.bind(short)?;
    a.mov_imm64(3, 1)?;
    a.mov_imm64(4, 1)?;
    a.bind(counted)?;
    a.store(Width::Dword, 1, 31, PASS_SLICES)?;
    a.store(Width::Dword, 3, 31, UNITS)?;
    a.store(Width::Dword, 4, 31, PES)?;
    for index in 0..stream.main_count() {
        region(&mut a, 23, R_MAIN + MAIN_STEP * index as u64)?;
        a.load(Width::Dword, 3, 31, UNITS)?;
        patch(&mut a, stream, index)?;
        clean(&mut a, 23, MAIN_BYTES)?;
    }
    let unit_out = 1 + stream.unit_shift();
    for pe in 0..pes {
        let inactive = a.label();
        let next = a.label();
        a.load(Width::Dword, 1, 31, PES)?;
        a.cmp_imm64(1, pe as u16)?;
        a.b_cond(Condition::Ls, inactive)?;
        for input in 0..inputs {
            // Input run: base + pe·64·units·unit bytes into every slice.
            let unit_in = (stream.element(input) << stream.unit_shift()).trailing_zeros() as u8;
            a.load(Width::Dword, 3, 31, UNITS)?;
            a.lsl_imm64(3, 3, unit_in)?;
            a.load(Width::Dword, 1, 31, INPUTS[input])?;
            if pe > 0 {
                a.mov_imm64(4, SLICES * pe as u64)?;
                a.mul_reg64(4, 3, 4)?;
                a.add_reg64(1, 1, 4)?;
            }
            a.mov_imm64(2, SLICE_WINDOW + u64::from(stream.input_sram(input)))?;
            a.mov_imm64(4, SLICE_STRIDE)?;
            a.lsr_imm64(5, 3, 8)?;
            region(&mut a, 22, R_IN[input] + 256 * pe as u64)?;
            run_descriptor(&mut a)?;
            publish_slot(&mut a, SL_IN[input], pe)?;
        }
        // Output run: slices → OUT + pe·64·units·unit output bytes.
        a.mov_imm64(1, SLICE_WINDOW + u64::from(stream.output_sram()))?;
        a.load(Width::Dword, 4, 31, UNITS)?;
        a.lsl_imm64(4, 4, unit_out)?;
        a.load(Width::Dword, 2, 31, OUT)?;
        if pe > 0 {
            a.mov_imm64(3, SLICES * pe as u64)?;
            a.mul_reg64(3, 4, 3)?;
            a.add_reg64(2, 2, 3)?;
        }
        a.mov_imm64(3, SLICE_STRIDE)?;
        a.lsr_imm64(5, 4, 8)?;
        region(&mut a, 22, R_OUT + 256 * pe as u64)?;
        run_descriptor(&mut a)?;
        publish_slot(&mut a, SL_OUT, pe)?;
        a.b(next)?;
        a.bind(inactive)?;
        a.mov_imm64(1, EMPTY_SLOT)?;
        for table in SL_IN.iter().take(inputs).chain([&SL_OUT]) {
            a.store(Width::Dword, 1, 31, table + 8 * pe as u32)?;
        }
        a.bind(next)?;
    }
    a.mov_imm64(1, EMPTY_SLOT)?;
    for pe in pes..MAX_PES {
        for table in SL_IN.iter().take(inputs).chain([&SL_OUT]) {
            a.store(Width::Dword, 1, 31, table + 8 * pe as u32)?;
        }
    }
    // LOADSFR operands: X4 SRAM page table, X9 Main copy.
    a.adr(4, page_table)?;
    a.mov_imm64(24, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 4, 24)?;
    region(&mut a, 9, R_MAIN)?;
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    a.orr_reg64(9, 9, 24)?;
    a.mov_imm64(25, MAIN_STEP)?;
    a.add_reg64(25, 9, 25)?;
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait_dma = TucCommand::wait(false, 1, 0);
    let table = |table: u32| -> [TucOperand; 4] {
        std::array::from_fn(|pe| TucOperand::Stack(table + 8 * pe as u32))
    };
    let mut commands = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    for &input in SL_IN.iter().take(inputs) {
        commands.extend([(dma, table(input)), (wait_dma, empty)]);
    }
    for index in 0..stream.main_count() {
        let image = TucOperand::Register(if index == 0 { 9 } else { 25 });
        commands.push((op4, [image, imm(0), imm(0), imm(0)]));
        if let Some(branch) = stream.branch(index) {
            // The branch word goes in by SETSFR after the image, as the
            // supplied product batches write it.
            commands.push((TucCommand::registers(2, [0, 1, 0, 0], false)?,
                [imm(branch), imm(0x0000_0008_00ff_1230), imm(0), imm(0)]));
        }
        commands.extend([
            (TucCommand::execute(false, 0, 0x2b), empty),
            (TucCommand::wait(false, 0, 0), empty),
        ]);
    }
    commands.extend([(dma, table(SL_OUT)), (wait_dma, empty)]);
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))?;
    // Advance by the pass: PEs · slices · units · 128 elements.
    a.load(Width::Dword, 1, 31, UNITS)?;
    a.load(Width::Dword, 2, 31, PES)?;
    a.mul_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, PASS_SLICES)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, stream.unit_shift())?;
    a.load(Width::Dword, 2, 31, LEFT)?;
    a.sub_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, LEFT)?;
    for (&local, bytes) in INPUTS.iter().take(inputs).enumerate()
        .map(|(input, local)| (local, stream.element(input))).chain([(&OUT, 2)]) {
        a.load(Width::Dword, 2, 31, local)?;
        a.lsl_imm64(3, 1, bytes.trailing_zeros() as u8)?;
        a.add_reg64(2, 2, 3)?;
        a.store(Width::Dword, 2, 31, local)?;
    }
    a.b(next_pass)?;

    // Remaining elements: the core body over an argument table in the region.
    a.bind(tail)?;
    a.load(Width::Dword, 3, 31, LEFT)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    region(&mut a, 19, R_ARGS)?;
    for (index, &local) in INPUTS.iter().take(inputs).chain([&OUT]).enumerate() {
        a.load(Width::Dword, 1, 31, local)?;
        a.store(Width::Dword, 1, 19, 8 * index as u32)?;
    }
    a.store(Width::Dword, 3, 19, 8 * (inputs as u32 + 1))?;
    a.store(Width::Dword, 31, 19, ARG_SCALAR)?;
    a.mov_imm64(20, 0)?;
    a.bl(core_entry)?;
    a.b(returned)?;
    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.b(returned)?;
    // A batch that does not retire records the TUC command head and tail
    // (`{count, head | tail << 8}` at `STALL_RECORD`) and returns its status.
    a.bind(stalled)?;
    a.mov_imm64(2, 0x0c00_0000)?;
    a.load(Width::Dword, 3, 2, 0x20)?;
    a.load(Width::Dword, 4, 2, 0x28)?;
    a.lsl_imm64(4, 4, 8)?;
    a.orr_reg64(3, 3, 4)?;
    a.mov_imm64(10, STALL_RECORD)?;
    a.load(Width::Dword, 11, 10, 0)?;
    a.add_imm64(11, 11, 1)?;
    a.store(Width::Dword, 11, 10, 0)?;
    a.store(Width::Dword, 3, 10, 8)?;
    a.dc_civac(10)?;
    a.dsb_sy();
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(FRAME)?;
    a.ret(30)?;
    // The core body, 256-byte aligned.
    while a.word_count() % 64 != 0 { a.emit_word(0xd503_201f); }
    a.bind(core_entry)?;
    for word in core.bytes.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

// RMSNorm rows on the lead PE's 64 slices: the core keeps the source's
// column-order FP32 square sums and `1 / sqrt(sum / width + epsilon)`; the
// vector units compute `y = bf16(x · inverse)` and `bf16(y · gamma)`.
// Slice r holds row r of a group of at most NORM_GROUP rows: the BF16 row,
// its FP32 widening, a run of the row's inverse and the gamma row.
const NX: u32 = 0;
const NXW: u32 = 0x1_0000;
const NI: u32 = 0x2_0000;
const NY: u32 = 0x3_0000;
const NG: u32 = 0x3_8000;
const NZ: u32 = 0x4_0000;
/// Widest normalized row: 32 units of 128 elements.
const NORM_MAX_WIDTH: u64 = 4096;
const LOCAL_WINDOW: u64 = 0x1000_0000;
// Frame words after the saved X19..X30.
const N_IN: u32 = 96;
const N_GAMMA: u32 = 104;
const N_OUT: u32 = 112;
const N_LEFT: u32 = 120;
const N_WIDTH: u32 = 128;
const N_UNITS: u32 = 136;
const N_ROWB: u32 = 144;
const N_GROUP: u32 = 152;
const N_REGION: u32 = 160;
// Region: four descriptors, three Mains, NORM_GROUP inverse patterns of 256 bytes.
const N_DESCRIPTORS: u64 = 0;
const N_MAINS: u64 = 1024;
const N_PATTERNS: u64 = 5120;
/// Rows per batch: one row per slice of the lead PE.
const NORM_GROUP: u64 = 32;
/// Calls of at most this many rows run the core body: about 4 µs per row
/// against a slice batch of about 12 µs plus 1.6 µs per row.
const CORE_NORM_ROWS: u64 = 4;
const N_REGION_BYTES: u32 = 5120 + NORM_GROUP as u32 * 256;
const N_FRAME: u32 = LOCALS + 256 + N_REGION_BYTES;
const DC_CVAC: u32 = 0xd50b_7a20;
const DC_CIVAC: u32 = 0xd50b_7e20;
const DC_IVAC: u32 = 0xd508_7620;

/// Native stack of the RMSNorm body and its core fallback.
pub const NORM_STACK_BYTES: usize = N_FRAME as usize + crate::native_core::NORM_STACK_BYTES + 64;

/// Apply the cache operation `word` to the 64-byte lines of
/// [X{base}, X{base} + X{bytes}) when the span lies in the PE-local window.
/// Uses X8..X10.
fn lines(a: &mut RngdAssembler, word: u32, base: u8, bytes: u8) -> Result<(), String> {
    let (next, finished) = (a.label(), a.label());
    a.mov_imm64(10, LOCAL_WINDOW)?;
    a.cmp_reg64(base, 10)?;
    a.b_cond(Condition::Cs, finished)?;
    a.mov_imm64(10, !63)?;
    a.and_reg64(8, base, 10)?;
    a.add_reg64(9, base, bytes)?;
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(8, 9)?;
    a.b_cond(Condition::Cs, finished)?;
    a.emit_word(word | 8);
    a.add_imm64(8, 8, 64)?;
    a.b(next)?;
    a.bind(finished)?;
    a.dsb_sy();
    Ok(())
}

/// Write the descriptor at X{at}: X{src} → X{dst}, X{count} 256-byte
/// fragments at strides X{src_step}/X{dst_step}, over X{slices} slices at
/// strides X{src_slice}/X{dst_slice}. Then clean it. Uses X7..X10.
#[allow(clippy::too_many_arguments)]
fn slice_descriptor(a: &mut RngdAssembler, at: u8, src: u8, dst: u8, count: u8,
    src_step: u8, dst_step: u8, slices: u8, src_slice: u8, dst_slice: u8)
    -> Result<(), String>
{
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, at, offset)?;
    }
    a.store(Width::Dword, src, at, 0x10)?;
    a.store(Width::Dword, dst, at, 0x18)?;
    a.mov_imm64(7, 1)?;
    for base in [0x20_u32, 0x50] {
        for axis in 0..8 {
            let register = match axis { 1 => count, 2 => slices, _ => 7 };
            a.store(Width::Half, register, at, base + 2 * axis)?;
        }
    }
    a.mov_imm64(7, FRAGMENT)?;
    a.store(Width::Word, 7, at, 0x30)?;
    a.store(Width::Word, 7, at, 0x60)?;
    a.store(Width::Word, src_step, at, 0x34)?;
    a.store(Width::Word, dst_step, at, 0x64)?;
    a.store(Width::Word, src_slice, at, 0x38)?;
    a.store(Width::Word, dst_slice, at, 0x68)?;
    a.mov_imm64(7, 256)?;
    lines(a, DC_CVAC, at, 7)
}

/// `rms_norm_rows(input, gamma, output, rows, width, epsilon)` with the
/// scale and gamma products on the vector units. Rows outside the PE-local
/// window, widths that are not whole 128-element units or exceed 4096, and
/// operands off 256-byte boundaries take the core body.
pub fn emit_rms_norm(arguments: crate::native_core::NormArguments)
    -> Result<NativeDeviceTask, String>
{
    use crate::native_core::{dup_lane, prefetch, three, widen};
    let core = crate::native_core::emit_rms_norm_rows(arguments)?;
    let mut a = RngdAssembler::new();
    let core_entry = a.label();
    let returned = a.label();
    let stalled = a.label();
    let next_group = a.label();
    let finished = a.label();
    let skip = a.label();
    a.b(skip)?;
    let mut main_bytes = Vec::new();
    for main in [widen_main(NX, NXW)?, pair_main(Pair::Mul, true, NXW, NI, NY)?,
        pair_main(Pair::Mul, false, NY, NG, NZ)?] {
        main_bytes.extend_from_slice(main.bytes());
        main_bytes.resize(main_bytes.len().next_multiple_of(MAIN_STEP as usize), 0);
    }
    let main_data = a.append_data_aligned(&main_bytes, 16)?;
    let page_table = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(skip)?;
    // Admission on X1 input, X2 gamma, X3 output, X4 rows, X5 width.
    for (slot, register) in [(arguments.input, 1_u8), (arguments.gamma, 2), (arguments.output, 3)] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Dword, 4, 19, arguments.rows * 8)?;
    a.load(Width::Dword, 5, 19, arguments.width * 8)?;
    // A few rows finish sooner on the core than through the slice batch.
    a.cmp_imm64(4, CORE_NORM_ROWS as u16)?;
    a.b_cond(Condition::Ls, core_entry)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, core_entry)?;
    a.mov_imm64(6, 127)?;
    a.and_reg64(6, 5, 6)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, core_entry)?;
    a.mov_imm64(6, NORM_MAX_WIDTH)?;
    a.cmp_reg64(5, 6)?;
    a.b_cond(Condition::Hi, core_entry)?;
    a.mov_imm64(6, LOCAL_WINDOW)?;
    a.cmp_reg64(1, 6)?;
    a.b_cond(Condition::Cs, core_entry)?;
    a.orr_reg64(6, 1, 2)?;
    a.orr_reg64(6, 6, 3)?;
    a.mov_imm64(7, FRAGMENT - 1)?;
    a.and_reg64(6, 6, 7)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, core_entry)?;

    a.reserve_stack(N_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.store(Width::Dword, 1, 31, N_IN)?;
    a.store(Width::Dword, 2, 31, N_GAMMA)?;
    a.store(Width::Dword, 3, 31, N_OUT)?;
    a.store(Width::Dword, 4, 31, N_LEFT)?;
    a.store(Width::Dword, 5, 31, N_WIDTH)?;
    a.lsr_imm64(6, 5, 7)?;
    a.store(Width::Dword, 6, 31, N_UNITS)?;
    a.add_reg64(6, 5, 5)?;
    a.store(Width::Dword, 6, 31, N_ROWB)?;
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, N_REGION)?;
    // v19 = epsilon, v20 = width, v21 = 1.0.
    a.mov_imm64(1, u64::from(arguments.epsilon))?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Word, 1, 1, 0)?;
    a.emit_word(three(0x4e04_0c00, 19, 1, 0)); // dup v19.4s, w1
    a.emit_word(0x9e23_00a0 | 20); // ucvtf s20, x5
    dup_lane(&mut a, 20, 20, 0);
    a.mov_imm64(1, 0x3f80_0000)?;
    a.emit_word(three(0x4e04_0c00, 21, 1, 0)); // dup v21.4s, w1
    // Main copies at region + N_MAINS, patched for the row's units.
    a.adr(1, main_data)?;
    a.load(Width::Dword, 2, 31, N_REGION)?;
    a.add_imm64(2, 2, N_MAINS as u16)?;
    a.mov_imm64(3, main_bytes.len() as u64 / 8)?;
    let copy = a.label();
    a.bind(copy)?;
    a.load(Width::Dword, 4, 1, 0)?;
    a.store(Width::Dword, 4, 2, 0)?;
    a.add_imm64(1, 1, 8)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    for index in 0..3_u64 {
        a.load(Width::Dword, 23, 31, N_REGION)?;
        a.mov_imm64(1, N_MAINS + MAIN_STEP * index)?;
        a.add_reg64(23, 23, 1)?;
        a.load(Width::Dword, 3, 31, N_UNITS)?;
        if index == 0 { widen_patch(&mut a)?; } else { pair_patch(&mut a)?; }
        clean(&mut a, 23, MAIN_BYTES)?;
    }

    a.bind(next_group)?;
    a.load(Width::Dword, 25, 31, N_LEFT)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.mov_imm64(1, NORM_GROUP)?;
    a.cmp_reg64(25, 1)?;
    a.csel64(25, 25, 1, Condition::Cc)?;
    a.store(Width::Dword, 25, 31, N_GROUP)?;
    // Core: four rows a block, each row's square sum in its own lane in
    // column order, then the inverse and a 256-byte run of it per row.
    a.load(Width::Dword, 21, 31, N_IN)?;
    a.load(Width::Dword, 26, 31, N_ROWB)?;
    a.load(Width::Dword, 22, 31, N_WIDTH)?;
    a.load(Width::Dword, 28, 31, N_REGION)?;
    a.mov_imm64(1, N_PATTERNS)?;
    a.add_reg64(28, 28, 1)?;
    let (next_block, sums_done) = (a.label(), a.label());
    a.bind(next_block)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, sums_done)?;
    a.mov_imm64(1, 4)?;
    a.cmp_reg64(25, 1)?;
    a.csel64(27, 25, 1, Condition::Cc)?;
    for row in 0..4_u8 {
        a.mov_imm64(1, u64::from(row))?;
        a.sub_imm64(2, 27, 1)?;
        a.cmp_reg64(1, 2)?;
        a.csel64(1, 1, 2, Condition::Cc)?;
        a.mul_reg64(1, 1, 26)?;
        a.add_reg64(6 + row, 21, 1)?;
    }
    for row in 0..4_u8 { a.mov_reg64(1 + row, 6 + row)?; }
    a.emit_word(0x6f00_e416); // movi v22.2d, #0
    a.mov_reg64(5, 22)?;
    let (sum, summed) = (a.label(), a.label());
    a.bind(sum)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, summed)?;
    for row in 0..4_u8 {
        a.emit_word(prefetch(1 + row, 512));
        a.emit_word(0x3cc1_0400 | (u32::from(1 + row) << 5) | u32::from(row)); // ldr qR, [xR+1], #16
    }
    for row in 0..4_u8 {
        widen(&mut a, 24 + 2 * row, 25 + 2 * row, row);
    }
    for half in 0..2_u8 {
        let [r0, r1, r2, r3] = [24 + half, 26 + half, 28 + half, 30 + half];
        a.emit_word(three(0x4e80_2800, 4, r0, r1)); // trn1 v4.4s
        a.emit_word(three(0x4e80_6800, 5, r0, r1)); // trn2 v5.4s
        a.emit_word(three(0x4e80_2800, 6, r2, r3)); // trn1 v6.4s
        a.emit_word(three(0x4e80_6800, 23, r2, r3)); // trn2 v23.4s
        a.emit_word(three(0x4ec0_2800, 0, 4, 6)); // trn1 v0.2d: column 0
        a.emit_word(three(0x4ec0_2800, 1, 5, 23)); // trn1 v1.2d: column 1
        a.emit_word(three(0x4ec0_6800, 2, 4, 6)); // trn2 v2.2d: column 2
        a.emit_word(three(0x4ec0_6800, 3, 5, 23)); // trn2 v3.2d: column 3
        for column in 0..4_u8 {
            a.emit_word(three(0x6e20_dc00, column, column, column)); // fmul x * x
            a.emit_word(three(0x4e20_d400, 22, 22, column)); // fadd sum += x * x
        }
    }
    a.sub_imm64(5, 5, 8)?;
    a.b(sum)?;
    a.bind(summed)?;
    a.emit_word(three(0x6e20_fc00, 7, 22, 20)); // fdiv v7 = sum / width
    a.emit_word(three(0x4e20_d400, 7, 7, 19)); // fadd v7 += epsilon
    a.emit_word(three(0x6ea1_f800, 7, 7, 0)); // fsqrt v7
    a.emit_word(three(0x6e20_fc00, 7, 21, 7)); // fdiv v7 = 1 / v7
    for row in 0..4_u8 {
        dup_lane(&mut a, 6, 7, row);
        for step in 0..16_u32 {
            // str q6, [x28, #(256·row + 16·step)]
            let offset = 256 * u32::from(row) + 16 * step;
            a.emit_word(0x3d80_0000 | ((offset / 16) << 10) | (28 << 5) | 6);
        }
    }
    a.add_imm64(28, 28, 1024)?;
    a.mul_reg64(1, 27, 26)?;
    a.add_reg64(21, 21, 1)?;
    a.sub_reg64(25, 25, 27)?;
    a.b(next_block)?;
    a.bind(sums_done)?;

    // Cache lines: the DMA reads the rows and the runs, and writes the output.
    a.load(Width::Dword, 25, 31, N_GROUP)?;
    a.load(Width::Dword, 26, 31, N_ROWB)?;
    a.mul_reg64(27, 25, 26)?;
    a.load(Width::Dword, 1, 31, N_IN)?;
    lines(&mut a, DC_CVAC, 1, 27)?;
    a.load(Width::Dword, 1, 31, N_OUT)?;
    lines(&mut a, DC_CIVAC, 1, 27)?;
    a.load(Width::Dword, 1, 31, N_REGION)?;
    a.mov_imm64(2, N_PATTERNS)?;
    a.add_reg64(1, 1, 2)?;
    a.lsl_imm64(2, 25, 8)?;
    lines(&mut a, DC_CVAC, 1, 2)?;
    // Descriptors: X24 rows, X25 inverse runs, X26 gamma, X27 results.
    a.load(Width::Dword, 1, 31, N_REGION)?;
    for (index, register) in [24_u8, 25, 26, 27].into_iter().enumerate() {
        a.add_imm64(register, 1, (N_DESCRIPTORS + 256 * index as u64) as u16)?;
    }
    a.load(Width::Dword, 3, 31, N_GROUP)?;
    a.load(Width::Dword, 4, 31, N_UNITS)?;
    a.load(Width::Dword, 5, 31, N_ROWB)?;
    a.mov_imm64(6, FRAGMENT)?;
    a.mov_imm64(17, SLICE_STRIDE)?;
    // Rows: X1 input → slice X; W fragments; slice stride row bytes.
    a.load(Width::Dword, 1, 31, N_IN)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(NX))?;
    slice_descriptor(&mut a, 24, 1, 2, 4, 6, 6, 3, 5, 17)?;
    // Inverse runs: 2W fragments of the row's 256-byte pattern.
    a.load(Width::Dword, 1, 31, N_REGION)?;
    a.mov_imm64(2, N_PATTERNS)?;
    a.add_reg64(1, 1, 2)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(NI))?;
    a.add_reg64(23, 4, 4)?;
    slice_descriptor(&mut a, 25, 1, 2, 23, 31, 6, 3, 6, 17)?;
    // Gamma: the same W fragments into every slice.
    a.load(Width::Dword, 1, 31, N_GAMMA)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(NG))?;
    slice_descriptor(&mut a, 26, 1, 2, 4, 6, 6, 3, 31, 17)?;
    // Results: slice Z → output rows.
    a.mov_imm64(1, SLICE_WINDOW + u64::from(NZ))?;
    a.load(Width::Dword, 2, 31, N_OUT)?;
    slice_descriptor(&mut a, 27, 1, 2, 4, 6, 6, 3, 17, 5)?;
    // LOADSFR operands: X4 page table, X9/X21/X28 Main copies.
    a.adr(4, page_table)?;
    a.mov_imm64(10, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 4, 10)?;
    a.load(Width::Dword, 1, 31, N_REGION)?;
    a.mov_imm64(10, 0xff_1000_a500_0000)?;
    for (index, register) in [9_u8, 21, 28].into_iter().enumerate() {
        a.mov_imm64(2, N_MAINS + MAIN_STEP * index as u64)?;
        a.add_reg64(register, 1, 2)?;
        a.orr_reg64(register, register, 10)?;
    }
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait_dma = TucCommand::wait(false, 1, 0);
    let lead = |register: u8| [TucOperand::Register(register), imm(EMPTY_SLOT),
        imm(EMPTY_SLOT), imm(EMPTY_SLOT)];
    let branch = (TucCommand::registers(2, [0, 1, 0, 0], false)?,
        [imm(BRANCH_COUNT16), imm(0x0000_0008_00ff_1230), imm(0), imm(0)]);
    let exec = [(TucCommand::execute(false, 0, 0x2b), empty), (TucCommand::wait(false, 0, 0), empty)];
    let mut commands = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
        (dma, lead(24)), (wait_dma, empty),
        (dma, lead(25)), (wait_dma, empty),
        (dma, lead(26)), (wait_dma, empty),
        (op4, [TucOperand::Register(9), imm(0), imm(0), imm(0)]),
    ];
    commands.extend(exec);
    commands.extend([(op4, [TucOperand::Register(21), imm(0), imm(0), imm(0)]), branch]);
    commands.extend(exec);
    commands.extend([(op4, [TucOperand::Register(28), imm(0), imm(0), imm(0)]), branch]);
    commands.extend(exec);
    commands.extend([(dma, lead(27)), (wait_dma, empty)]);
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))?;
    // The DMA wrote local output lines; drop the core's copies.
    a.load(Width::Dword, 25, 31, N_GROUP)?;
    a.load(Width::Dword, 26, 31, N_ROWB)?;
    a.mul_reg64(27, 25, 26)?;
    a.load(Width::Dword, 1, 31, N_OUT)?;
    lines(&mut a, DC_IVAC, 1, 27)?;
    for local in [N_IN, N_OUT] {
        a.load(Width::Dword, 1, 31, local)?;
        a.add_reg64(1, 1, 27)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, N_LEFT)?;
    a.sub_reg64(1, 1, 25)?;
    a.store(Width::Dword, 1, 31, N_LEFT)?;
    a.b(next_group)?;

    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.b(returned)?;
    // A batch that does not retire records the TUC command head and tail
    // (`{count, head | tail << 8}` at `STALL_RECORD`) and returns its status.
    a.bind(stalled)?;
    a.mov_imm64(2, 0x0c00_0000)?;
    a.load(Width::Dword, 3, 2, 0x20)?;
    a.load(Width::Dword, 4, 2, 0x28)?;
    a.lsl_imm64(4, 4, 8)?;
    a.orr_reg64(3, 3, 4)?;
    a.mov_imm64(10, STALL_RECORD)?;
    a.load(Width::Dword, 11, 10, 0)?;
    a.add_imm64(11, 11, 1)?;
    a.store(Width::Dword, 11, 10, 0)?;
    a.store(Width::Dword, 3, 10, 8)?;
    a.dc_civac(10)?;
    a.dsb_sy();
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.release_stack(N_FRAME)?;
    a.ret(30)?;
    // The core body, 256-byte aligned; it returns to the caller itself.
    while a.word_count() % 64 != 0 { a.emit_word(0xd503_201f); }
    a.bind(core_entry)?;
    for word in core.bytes.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}
