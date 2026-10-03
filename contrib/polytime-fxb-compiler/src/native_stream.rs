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
    /// `bf16(a + b)` of BF16 `a` and `b`.
    AddBf16,
}

/// Integer argument slots: inputs in call order, output, length.
#[derive(Clone, Copy, Debug)]
pub struct StreamArguments {
    pub inputs: [Option<u32>; 2],
    pub output: u32,
    pub length: u32,
}

/// Branch unit count mode: the branch ID advances every 16 operands.
pub(crate) const BRANCH_COUNT16: u64 = 0x1000_0002;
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
            Elementwise::AddBf16 => Some(Self::AddBf16),
            _ => None,
        }
    }

    fn input_count(self) -> usize {
        match self { Self::SiluF32ToBf16 => 1, _ => 2 }
    }
    /// Element bytes of input `input`.
    fn element(self, input: usize) -> u64 {
        match (self, input) {
            (Self::SiluF32ToBf16, _) | (Self::AddF32Bf16ToBf16, 0) => 4,
            _ => 2,
        }
    }
    /// Slice SRAM offsets of the operand runs.
    fn input_sram(self, input: usize) -> u32 {
        match self {
            Self::SiluF32ToBf16 => 0,
            Self::MulBf16 | Self::AddBf16 => input as u32 * 0x2_0000,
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
            Self::AddBf16 => crate::native_core::Elementwise::AddBf16,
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
            (Self::MulBf16 | Self::AddBf16, 0) | (Self::AddF32Bf16ToBf16, 1) => Some(BRANCH_COUNT16),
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
const REGION: u32 = 152;
const SL_IN: [u32; 2] = [160, 192];
const SL_OUT: u32 = 224;
/// Slices of the PE whose run descriptors the engine writes.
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
const MAIN_BYTES: u64 = 1320;
/// The core body reads its FP32 scalar word at byte 256 of the table.
const ARG_SCALAR: u32 = 256;
/// Stall record in the lead PE's IPC queue area that the host reads.
const STALL_RECORD: u64 = 0x40_ffe0;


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
pub(crate) enum Pair {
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
pub(crate) fn pair_main(pair: Pair, fp32: bool, first: u32, second: u32, target: u32)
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

/// [`pair_main`] over FP32 runs whose results stay FP32: Commit stores each
/// result flit as one 32-byte packet with no conversion.
pub(crate) fn pair_main_f32(pair: Pair, first: u32, second: u32, target: u32)
    -> Result<MainSfrImage, String>
{
    let mut main = pair_main(pair, true, first, second, target)?;
    main.set_u8(0x10c, 32)?;
    main.set_u8(0x10d, 32)?;
    main.set_i32(0x120, 32)?;
    main.set_u16(0x1c2, 0)?;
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
        (Stream::AddBf16, _) => pair_main(Pair::Add, false, stream.input_sram(0),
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
pub(crate) fn pair_patch(a: &mut RngdAssembler) -> Result<(), String> {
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

/// Frame words of the shared elementwise engine past the common words.
const OP: u32 = 272;
const P_INPUTS: u32 = 280;
const P_ELEMENT: [u32; 2] = [288, 296];
const P_SRAM: [u32; 2] = [304, 312];
const P_OUT_SRAM: u32 = 320;
const P_MAX_UNITS: u32 = 328;
/// Slices of the pass over every PE, and the element offset of the PE's run.
const SLICES_TOTAL: u32 = 336;
const OFFSET: u32 = 344;
/// PEs of the pass.
const ACTIVE: u32 = 352;
const S_LOCALS: u32 = 384;
const S_FRAME: u32 = S_LOCALS + 256 + REGION_BYTES;
/// Parameter row of one stream: inputs, element bytes of each input, the
/// SRAM offsets of the inputs and the output, units per slice, the byte
/// offset of the stream's Main images in the Main data and their word count.
const PARAM_SHIFT: u8 = 7;
/// DMA tags of the first input, the second input and the output.
const TAGS: [u64; 3] = [1, 2, 3];
/// Widest search past the least unit count for a count that divides the units.
const UNIT_SEARCH: u16 = 31;

pub const STACK_BYTES: usize = S_FRAME as usize + crate::native_core::STACK_BYTES + 64;

/// Store the descriptor at X22 with DMA tag `tag` in slot table TABLE for PE
/// `pe`; the pass cleans every descriptor once before its batch. Uses X10.
fn publish_tagged(a: &mut RngdAssembler, table: u32, pe: usize, tag: u64) -> Result<(), String> {
    globalize(a, 22, pe)?;
    a.mov_imm64(10, tag << 40)?;
    a.orr_reg64(22, 22, 10)?;
    a.store(Width::Dword, 22, 31, table + 8 * pe as u32)
}

/// Entry text of one elementwise leaf of the shared engine: the leaf's
/// arguments in X10..X13 (lhs, rhs, output, length) and its stream's index
/// in X9, then a branch that the linker binds to [`emit_shared`]'s body.
pub fn shared_entry(index: u32, stream: Stream, arguments: StreamArguments)
    -> Result<Vec<u8>, String>
{
    let load = |register: u32, slot: u32| 0xf940_0260 | (slot << 10) | register; // ldr xR, [x19, #8·slot]
    let lhs = arguments.inputs[0].ok_or("stream input slot")?;
    let rhs = if stream.input_count() == 2 { arguments.inputs[1].ok_or("stream input slot")? }
        else { lhs };
    if [lhs, rhs, arguments.output, arguments.length].iter().any(|&slot| slot > 4095)
        || index > 0xffff {
        return Err(String::from("stream entry slot exceeds its field"));
    }
    let words = [load(10, lhs), load(11, rhs), load(12, arguments.output),
        load(13, arguments.length), 0xd280_0009 | (index << 5), 0x1400_0000];
    Ok(words.iter().flat_map(|word| word.to_le_bytes()).collect())
}

/// One TUC batch of a pass of `stream`: both input runs and the Main image
/// go out before the waits, so the transfers and the image load overlap.
fn pass_batch(stream: Stream) -> Result<Vec<(TucCommand, [TucOperand; 4])>, String> {
    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let set = TucCommand::registers(2, [0, 1, 0, 0], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let table = |table: u32| -> [TucOperand; 4] {
        std::array::from_fn(|pe| TucOperand::Stack(table + 8 * pe as u32))
    };
    let mut commands = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    for &input in SL_IN.iter().take(stream.input_count()) {
        commands.push((dma, table(input)));
    }
    for index in 0..stream.main_count() {
        let image = TucOperand::Register(if index == 0 { 9 } else { 25 });
        commands.push((op4, [image, imm(0), imm(0), imm(0)]));
        if let Some(branch) = stream.branch(index) {
            // The branch word goes in by SETSFR after the image, as the
            // supplied product batches write it.
            commands.push((set, [imm(branch), imm(0x0000_0008_00ff_1230), imm(0), imm(0)]));
        }
        if index == 0 {
            for &tag in TAGS.iter().take(stream.input_count()) {
                commands.push((TucCommand::wait(false, 1, tag as u16), empty));
            }
        }
        commands.extend([
            (TucCommand::execute(false, 0, 0x2b), empty),
            (TucCommand::wait(false, 0, 0), empty),
        ]);
    }
    commands.extend([(dma, table(SL_OUT)), (TucCommand::wait(false, 1, TAGS[2] as u16), empty)]);
    Ok(commands)
}

/// The elementwise engine shared by the leaves of `streams` over `pes` fused
/// PEs; each leaf enters through its [`shared_entry`].
///
/// A pass gives each slice a run of `U` whole 128-element units: `U` is the
/// least count from `ceil(units / slices)` on that divides the units, so one
/// pass covers the array, else the widest whole-slice pass runs first. The
/// pass's `S` slices split over the PEs in order (each PE's runs are
/// contiguous in the arrays). Arrays outside HBM, unaligned arrays, an
/// output inside an input past its base, and a tail below one unit take the
/// stream's core body.
pub fn emit_shared(streams: &[Stream], pes: usize) -> Result<NativeDeviceTask, String> {
    if pes == 0 || pes > MAX_PES { return Err(String::from("stream PE count")); }
    if streams.is_empty() || streams.len() > 64 { return Err(String::from("stream count")); }
    let mut a = RngdAssembler::new();
    let returned = a.label();
    let tail = a.label();
    let finished = a.label();
    let next_pass = a.label();
    let stalled = a.label();
    let submitted = a.label();
    let skip = a.label();
    let core_entries = streams.iter().map(|_| a.label()).collect::<Vec<_>>();
    let copy_entry = a.label();
    a.b(skip)?;
    let mut main_bytes = Vec::new();
    let mut params = Vec::new();
    for &stream in streams {
        let offset = main_bytes.len();
        for index in 0..stream.main_count() {
            main_bytes.extend_from_slice(main_template(stream, index)?.bytes());
            main_bytes.resize(offset + MAIN_STEP as usize * (index + 1), 0);
        }
        let mut row = [stream.input_count() as u64, stream.element(0), stream.element(1),
            u64::from(stream.input_sram(0)), u64::from(stream.input_sram(1)),
            u64::from(stream.output_sram()), stream.max_units(), offset as u64,
            MAIN_STEP * stream.main_count() as u64 / 8, 0, 0, 0, 0, 0, 0, 0].to_vec();
        row.truncate(1 << (PARAM_SHIFT - 3));
        for value in row { params.extend_from_slice(&value.to_le_bytes()); }
    }
    let main_data = a.append_data_aligned(&main_bytes, 16)?;
    let param_data = a.append_data_aligned(&params, 8)?;
    let page_table = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(skip)?;

    a.reserve_stack(S_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.store(Width::Dword, 9, 31, OP)?;
    a.adr(25, param_data)?;
    a.lsl_imm64(1, 9, PARAM_SHIFT)?;
    a.add_reg64(25, 25, 1)?;
    for (index, word) in [P_INPUTS, P_ELEMENT[0], P_ELEMENT[1], P_SRAM[0], P_SRAM[1],
        P_OUT_SRAM, P_MAX_UNITS].into_iter().enumerate() {
        a.load(Width::Dword, 1, 25, 8 * index as u32)?;
        a.store(Width::Dword, 1, 31, word)?;
    }
    for (register, local) in [(10_u8, INPUTS[0]), (11, INPUTS[1]), (12, OUT)] {
        a.add_reg64(1, 20, register)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.store(Width::Dword, 13, 31, LEFT)?;
    a.add_imm64(1, 31, (S_LOCALS + 255) as u16)?;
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
    for (input, &local) in INPUTS.iter().enumerate() {
        let independent = a.label();
        if input == 1 {
            a.load(Width::Dword, 1, 31, P_INPUTS)?;
            a.cmp_imm64(1, 2)?;
            a.b_cond(Condition::Ne, independent)?;
        }
        a.load(Width::Dword, 1, 31, local)?;
        a.cmp_reg64(1, 3)?;
        a.b_cond(Condition::Cc, tail)?;
        a.and_reg64(5, 1, 4)?;
        a.cmp_imm64(5, 0)?;
        a.b_cond(Condition::Ne, tail)?;
        a.cmp_reg64(2, 1)?;
        a.b_cond(Condition::Ls, independent)?;
        a.load(Width::Dword, 5, 31, LEFT)?;
        a.load(Width::Dword, 6, 31, P_ELEMENT[input])?;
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
    // The stream's Main images go to the region once; each pass patches them.
    a.adr(1, main_data)?;
    a.load(Width::Dword, 2, 25, 56)?;
    a.add_reg64(1, 1, 2)?;
    region(&mut a, 2, R_MAIN)?;
    a.load(Width::Dword, 3, 25, 64)?;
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
    // N units left; U from L = ceil(N / slices) while U divides N, else the
    // widest whole-slice pass.
    let span = SLICES * pes as u64;
    let (search, found, capped) = (a.label(), a.label(), a.label());
    a.load(Width::Dword, 1, 31, LEFT)?;
    a.lsr_imm64(1, 1, 7)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, tail)?;
    a.mov_imm64(2, span)?;
    a.add_reg64(3, 1, 2)?;
    a.sub_imm64(3, 3, 1)?;
    a.udiv_reg64(3, 3, 2)?;
    a.load(Width::Dword, 4, 31, P_MAX_UNITS)?;
    a.add_imm64(5, 3, UNIT_SEARCH)?;
    a.cmp_reg64(5, 4)?;
    a.csel64(5, 5, 4, Condition::Cc)?;
    a.mov_reg64(6, 3)?;
    a.bind(search)?;
    a.cmp_reg64(6, 5)?;
    a.b_cond(Condition::Hi, capped)?;
    a.udiv_reg64(7, 1, 6)?;
    a.mul_reg64(8, 7, 6)?;
    a.cmp_reg64(8, 1)?;
    a.b_cond(Condition::Eq, found)?;
    a.add_imm64(6, 6, 1)?;
    a.b(search)?;
    a.bind(capped)?;
    a.udiv_reg64(6, 1, 2)?;
    a.cmp_reg64(6, 4)?;
    a.csel64(6, 6, 4, Condition::Cc)?;
    a.mov_reg64(7, 2)?;
    a.bind(found)?;
    a.store(Width::Dword, 6, 31, UNITS)?;
    a.store(Width::Dword, 7, 31, SLICES_TOTAL)?;
    for (index, &stream) in streams.iter().enumerate() {
        let next = a.label();
        a.load(Width::Dword, 1, 31, OP)?;
        a.cmp_imm64(1, index as u16)?;
        a.b_cond(Condition::Ne, next)?;
        for main in 0..stream.main_count() {
            region(&mut a, 23, R_MAIN + MAIN_STEP * main as u64)?;
            a.load(Width::Dword, 3, 31, UNITS)?;
            patch(&mut a, stream, main)?;
            clean(&mut a, 23, MAIN_BYTES)?;
        }
        a.bind(next)?;
    }
    // The pass runs on P = min(pes, ceil(N / 64)) PEs, so a short array
    // stays on the lead's engine; PE p < P takes S / P slices, one more
    // while p < S mod P, at the element offset past the earlier PEs' runs.
    a.load(Width::Dword, 1, 31, LEFT)?;
    a.lsr_imm64(1, 1, 7)?;
    a.add_imm64(1, 1, (SLICES - 1) as u16)?;
    a.lsr_imm64(1, 1, 6)?;
    a.mov_imm64(2, pes as u64)?;
    a.cmp_reg64(1, 2)?;
    a.csel64(1, 1, 2, Condition::Cc)?;
    a.store(Width::Dword, 1, 31, ACTIVE)?;
    a.store(Width::Dword, 31, 31, OFFSET)?;
    for pe in 0..pes {
        let inactive = a.label();
        let next = a.label();
        a.load(Width::Dword, 2, 31, ACTIVE)?;
        a.cmp_imm64(2, pe as u16)?;
        a.b_cond(Condition::Ls, inactive)?;
        a.load(Width::Dword, 1, 31, SLICES_TOTAL)?;
        a.udiv_reg64(3, 1, 2)?;
        a.mul_reg64(4, 3, 2)?;
        a.sub_reg64(4, 1, 4)?;
        a.mov_imm64(5, pe as u64)?;
        a.add_imm64(6, 3, 1)?;
        a.cmp_reg64(5, 4)?;
        a.csel64(3, 6, 3, Condition::Cc)?;
        a.cmp_imm64(3, 0)?;
        a.b_cond(Condition::Eq, inactive)?;
        a.store(Width::Dword, 3, 31, PASS_SLICES)?;
        for input in 0..2 {
            let absent = a.label();
            if input == 1 {
                a.load(Width::Dword, 1, 31, P_INPUTS)?;
                a.cmp_imm64(1, 2)?;
                a.b_cond(Condition::Ne, absent)?;
            }
            // Input run: units · 128 elements per slice into every slice.
            a.load(Width::Dword, 6, 31, P_ELEMENT[input])?;
            a.load(Width::Dword, 3, 31, UNITS)?;
            a.mul_reg64(3, 3, 6)?;
            a.lsl_imm64(3, 3, 7)?;
            a.load(Width::Dword, 1, 31, OFFSET)?;
            a.mul_reg64(1, 1, 6)?;
            a.load(Width::Dword, 7, 31, INPUTS[input])?;
            a.add_reg64(1, 1, 7)?;
            a.load(Width::Dword, 2, 31, P_SRAM[input])?;
            a.mov_imm64(7, SLICE_WINDOW)?;
            a.add_reg64(2, 2, 7)?;
            a.mov_imm64(4, SLICE_STRIDE)?;
            a.lsr_imm64(5, 3, 8)?;
            region(&mut a, 22, R_IN[input] + 256 * pe as u64)?;
            run_descriptor(&mut a)?;
            publish_tagged(&mut a, SL_IN[input], pe, TAGS[input])?;
            a.bind(absent)?;
        }
        // Output run: slices → OUT + offset · 2 bytes.
        a.load(Width::Dword, 1, 31, P_OUT_SRAM)?;
        a.mov_imm64(7, SLICE_WINDOW)?;
        a.add_reg64(1, 1, 7)?;
        a.load(Width::Dword, 2, 31, OFFSET)?;
        a.lsl_imm64(2, 2, 1)?;
        a.load(Width::Dword, 7, 31, OUT)?;
        a.add_reg64(2, 2, 7)?;
        a.mov_imm64(3, SLICE_STRIDE)?;
        a.load(Width::Dword, 4, 31, UNITS)?;
        a.lsl_imm64(4, 4, 8)?;
        a.lsr_imm64(5, 4, 8)?;
        region(&mut a, 22, R_OUT + 256 * pe as u64)?;
        run_descriptor(&mut a)?;
        publish_tagged(&mut a, SL_OUT, pe, TAGS[2])?;
        a.load(Width::Dword, 1, 31, PASS_SLICES)?;
        a.load(Width::Dword, 2, 31, UNITS)?;
        a.mul_reg64(1, 1, 2)?;
        a.lsl_imm64(1, 1, 7)?;
        a.load(Width::Dword, 2, 31, OFFSET)?;
        a.add_reg64(2, 2, 1)?;
        a.store(Width::Dword, 2, 31, OFFSET)?;
        a.b(next)?;
        a.bind(inactive)?;
        a.mov_imm64(1, EMPTY_SLOT)?;
        for table in SL_IN.iter().chain([&SL_OUT]) {
            a.store(Width::Dword, 1, 31, table + 8 * pe as u32)?;
        }
        a.bind(next)?;
    }
    a.mov_imm64(1, EMPTY_SLOT)?;
    for pe in pes..MAX_PES {
        for table in SL_IN.iter().chain([&SL_OUT]) {
            a.store(Width::Dword, 1, 31, table + 8 * pe as u32)?;
        }
    }
    region(&mut a, 22, R_IN[0])?;
    clean(&mut a, 22, R_OUT + 256 * pes as u64 - R_IN[0])?;
    // LOADSFR operands: X4 SRAM page table, X9 Main copy, X25 the second Main.
    a.adr(4, page_table)?;
    a.mov_imm64(24, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 4, 24)?;
    region(&mut a, 9, R_MAIN)?;
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    a.orr_reg64(9, 9, 24)?;
    a.mov_imm64(25, MAIN_STEP)?;
    a.add_reg64(25, 9, 25)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    for (index, &stream) in streams.iter().enumerate() {
        let next = a.label();
        a.load(Width::Dword, 1, 31, OP)?;
        a.cmp_imm64(1, index as u16)?;
        a.b_cond(Condition::Ne, next)?;
        a.submit_tuc_batch_with_completion(&pass_batch(stream)?, 11, [12, 13, 14, 15],
            Some(stalled))?;
        a.b(submitted)?;
        a.bind(next)?;
    }
    a.bind(submitted)?;
    // Advance by the pass: S slices · U units · 128 elements.
    a.load(Width::Dword, 1, 31, SLICES_TOTAL)?;
    a.load(Width::Dword, 2, 31, UNITS)?;
    a.mul_reg64(1, 1, 2)?;
    a.lsl_imm64(1, 1, 7)?;
    a.load(Width::Dword, 2, 31, LEFT)?;
    a.sub_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, LEFT)?;
    for (input, &local) in INPUTS.iter().enumerate() {
        a.load(Width::Dword, 2, 31, local)?;
        a.load(Width::Dword, 3, 31, P_ELEMENT[input])?;
        a.mul_reg64(3, 1, 3)?;
        a.add_reg64(2, 2, 3)?;
        a.store(Width::Dword, 2, 31, local)?;
    }
    a.load(Width::Dword, 2, 31, OUT)?;
    a.lsl_imm64(3, 1, 1)?;
    a.add_reg64(2, 2, 3)?;
    a.store(Width::Dword, 2, 31, OUT)?;
    a.b(next_pass)?;

    // Remaining elements: the stream's core body over an argument table in
    // the region: lhs, rhs, output and length.
    a.bind(tail)?;
    a.load(Width::Dword, 3, 31, LEFT)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    region(&mut a, 19, R_ARGS)?;
    for (index, local) in [INPUTS[0], INPUTS[1], OUT].into_iter().enumerate() {
        a.load(Width::Dword, 1, 31, local)?;
        a.store(Width::Dword, 1, 19, 8 * index as u32)?;
    }
    a.store(Width::Dword, 3, 19, 24)?;
    a.store(Width::Dword, 31, 19, ARG_SCALAR)?;
    a.mov_imm64(20, 0)?;
    for (index, &entry) in core_entries.iter().enumerate() {
        let next = a.label();
        a.load(Width::Dword, 1, 31, OP)?;
        a.cmp_imm64(1, index as u16)?;
        a.b_cond(Condition::Ne, next)?;
        a.bl(entry)?;
        a.b(returned)?;
        a.bind(next)?;
    }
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
    a.release_stack(S_FRAME)?;
    a.ret(30)?;
    // The core bodies, 256-byte aligned, share one copy routine.
    for (&stream, &entry) in streams.iter().zip(&core_entries) {
        while a.word_count() % 64 != 0 { a.emit_word(0xd503_201f); }
        a.bind(entry)?;
        crate::native_core::emit_elementwise_local_into(&mut a, stream.core(),
            crate::native_core::ElementwiseArguments { left: 0,
                right: (stream.input_count() == 2).then_some(1), output: 2, length: 3,
                scalar: ARG_SCALAR }, copy_entry)?;
    }
    crate::native_core::append_copy(&mut a, copy_entry)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

// RMSNorm rows on the lead PE's 64 slices: the core keeps the source's
// lane-order FP32 square sums and `1 / sqrt(sum / width + epsilon)`; the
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
pub const CORE_NORM_ROWS: u64 = 4;
const N_REGION_BYTES: u32 = 5120 + NORM_GROUP as u32 * 256;
const N_FRAME: u32 = LOCALS + 256 + N_REGION_BYTES;
const DC_CVAC: u32 = 0xd50b_7a20;
const DC_CIVAC: u32 = 0xd50b_7e20;
const DC_IVAC: u32 = 0xd508_7620;

/// Native stack of the RMSNorm body and its core fallback.
pub const NORM_STACK_BYTES: usize = N_FRAME as usize + crate::native_core::NORM_STACK_BYTES + 64;

// Ranged RMSNorm on the slices: the core's inverse runs feed an FP32 scale
// product, whose FP32 rows multiply the widened gamma before one BF16
// rounding. Slice r also holds the FP32 products (NY, 16 KiB) and the
// widened gamma (NGW).
const NGW: u32 = 0x5_0000;
const R_DESCRIPTORS: u64 = 0;
const R_MAINS: u64 = 1024;
/// Four Main images.
const R_RUN_ARGS: u64 = R_MAINS + 4 * MAIN_STEP;
/// The inverse routine's argument table: seven slots and epsilon at byte 256.
const RUN_ARG_EPSILON: u32 = 256;
const R_RUNS: u64 = R_RUN_ARGS + 512;
/// Bytes of one of the two inverse run sets.
const RUN_SET: u64 = NORM_GROUP * crate::native_core::INVERSE_RUN_BYTES;
const R_REGION_BYTES: u32 = (R_RUNS + 2 * RUN_SET) as u32;
// Frame words beyond the shared norm words.
const N_PARTIALS: u32 = 168;
const N_MIRRORED: u32 = 176;
const N_EPSILON: u32 = 184;
/// CNTVCT of the last phase mark (`POLYTIME_NORM_PHASES`).
const N_TICKS: u32 = 192;
/// The run set of the group being prepared, 1 while a batch is in flight,
/// and that batch's output span.
const N_PARITY: u32 = 200;
const N_PENDING: u32 = 208;
const N_PREV_OUT: u32 = 216;
const N_PREV_BYTES: u32 = 224;

/// Base address of `{count, ticks}` pairs of the ranged RMSNorm's phases
/// when `POLYTIME_NORM_PHASES` names one: 0 setup, 1 the core's inverse runs,
/// 2 cache lines and descriptors, 3 the vector batch, 4 the output lines.
fn norm_phase_base() -> Option<u64> {
    std::env::var("POLYTIME_NORM_PHASES").ok()
        .and_then(|text| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok())
}

/// Add the ticks since the last mark to phase `index` (the first mark only
/// starts the clock). Uses X9..X12.
fn norm_phase(a: &mut RngdAssembler, index: Option<u64>) -> Result<(), String> {
    let Some(base) = norm_phase_base() else { return Ok(()) };
    a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
    let Some(index) = index else { return a.store(Width::Dword, 9, 31, N_TICKS) };
    a.load(Width::Dword, 10, 31, N_TICKS)?;
    a.store(Width::Dword, 9, 31, N_TICKS)?;
    a.sub_reg64(9, 9, 10)?;
    a.mov_imm64(10, base + 16 * index)?;
    a.emit_word(0xa940_314b); // ldp x11, x12, [x10]
    a.emit_word(0x9100_056b); // add x11, x11, #1
    a.emit_word(0x8b09_018c); // add x12, x12, x9
    a.emit_word(0xa900_314b); // stp x11, x12, [x10]
    a.dc_civac(10)
}
const R_FRAME: u32 = LOCALS + 256 + R_REGION_BYTES;
pub const RANGED_NORM_STACK_BYTES: usize = R_FRAME as usize
    + crate::native_core::RANGED_STACK_BYTES + 64;

/// `rms_norm_rows(input, gamma, output, rows, width, epsilon, partials,
/// mirrored)` with the scale and gamma products on the vector units: per
/// group of at most NORM_GROUP rows the core writes each row's ranged
/// inverse as a 256-byte FP32 run ([`crate::native_core::emit_rms_inverse_runs`]),
/// and the slices compute `y = x · inverse` in FP32 and `bf16(y · gamma)`.
/// Rows outside the PE-local window, at most CORE_NORM_ROWS rows, widths
/// that are not whole 128-element units or exceed 4096, and operands off
/// 256-byte boundaries take the core body.
pub fn emit_rms_norm_ranged(arguments: crate::native_core::RangedNormArguments)
    -> Result<NativeDeviceTask, String>
{
    use crate::native_core::{RangedNormArguments, INVERSE_RUN_BYTES};
    let core = crate::native_core::emit_rms_norm_ranged(arguments)?;
    let runs = crate::native_core::emit_rms_inverse_runs(RangedNormArguments { input: 0,
        gamma: 1, output: 2, rows: 3, width: 4, epsilon: RUN_ARG_EPSILON, partials: 5,
        mirrored: 6 })?;
    let mut a = RngdAssembler::new();
    let core_entry = a.label();
    let runs_entry = a.label();
    let returned = a.label();
    let stalled = a.label();
    let next_group = a.label();
    let finished = a.label();
    let skip = a.label();
    a.b(skip)?;
    let mut main_bytes = Vec::new();
    for main in [widen_main(NX, NXW)?, pair_main_f32(Pair::Mul, NXW, NI, NY)?,
        widen_main(NG, NGW)?, pair_main(Pair::Mul, true, NY, NGW, NZ)?] {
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

    a.reserve_stack(R_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    norm_phase(&mut a, None)?;
    a.store(Width::Dword, 1, 31, N_IN)?;
    a.store(Width::Dword, 2, 31, N_GAMMA)?;
    a.store(Width::Dword, 3, 31, N_OUT)?;
    a.store(Width::Dword, 4, 31, N_LEFT)?;
    a.store(Width::Dword, 5, 31, N_WIDTH)?;
    a.lsr_imm64(6, 5, 7)?;
    a.store(Width::Dword, 6, 31, N_UNITS)?;
    a.add_reg64(6, 5, 5)?;
    a.store(Width::Dword, 6, 31, N_ROWB)?;
    for (slot, local) in [(arguments.partials, N_PARTIALS), (arguments.mirrored, N_MIRRORED)] {
        a.load(Width::Dword, 6, 19, slot * 8)?;
        a.store(Width::Dword, 6, 31, local)?;
    }
    a.mov_imm64(6, u64::from(arguments.epsilon))?;
    a.add_reg64(6, 19, 6)?;
    a.load(Width::Word, 6, 6, 0)?;
    a.store(Width::Dword, 6, 31, N_EPSILON)?;
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, N_REGION)?;
    // Main copies at region + R_MAINS, patched for the row's units.
    a.adr(1, main_data)?;
    a.load(Width::Dword, 2, 31, N_REGION)?;
    a.add_imm64(2, 2, R_MAINS as u16)?;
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
    for index in 0..4_u64 {
        a.load(Width::Dword, 23, 31, N_REGION)?;
        a.mov_imm64(1, R_MAINS + MAIN_STEP * index)?;
        a.add_reg64(23, 23, 1)?;
        a.load(Width::Dword, 3, 31, N_UNITS)?;
        if index % 2 == 0 { widen_patch(&mut a)?; } else { pair_patch(&mut a)?; }
        clean(&mut a, 23, MAIN_BYTES)?;
    }

    norm_phase(&mut a, Some(0))?;
    // Batch k's vector pass runs while the core writes batch k + 1's
    // inverse runs into the other run set; batch k + 1's descriptors follow
    // once batch k retires.
    a.store(Width::Dword, 31, 31, N_PARITY)?;
    a.store(Width::Dword, 31, 31, N_PENDING)?;
    a.bind(next_group)?;
    a.load(Width::Dword, 25, 31, N_LEFT)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.mov_imm64(1, NORM_GROUP)?;
    a.cmp_reg64(25, 1)?;
    a.csel64(25, 25, 1, Condition::Cc)?;
    a.store(Width::Dword, 25, 31, N_GROUP)?;
    // X2 = this group's run set: region + R_RUNS + parity · RUN_SET.
    let run_set = |a: &mut RngdAssembler, dst: u8| -> Result<(), String> {
        a.load(Width::Dword, dst, 31, N_REGION)?;
        a.mov_imm64(10, R_RUNS)?;
        a.add_reg64(dst, dst, 10)?;
        a.load(Width::Dword, 10, 31, N_PARITY)?;
        a.mov_imm64(11, RUN_SET)?;
        a.mul_reg64(10, 10, 11)?;
        a.add_reg64(dst, dst, 10)
    };
    // Core: the group's inverse runs, through the argument table at region +
    // R_RUN_ARGS (absolute addresses, X20 = 0).
    a.load(Width::Dword, 1, 31, N_REGION)?;
    a.mov_imm64(2, R_RUN_ARGS)?;
    a.add_reg64(19, 1, 2)?;
    run_set(&mut a, 2)?;
    for (index, local) in [(0_u32, N_IN), (1, N_GAMMA)] {
        a.load(Width::Dword, 3, 31, local)?;
        a.store(Width::Dword, 3, 19, 8 * index)?;
    }
    a.store(Width::Dword, 2, 19, 16)?;
    a.store(Width::Dword, 25, 19, 24)?;
    for (index, local) in [(4_u32, N_WIDTH), (5, N_PARTIALS), (6, N_MIRRORED)] {
        a.load(Width::Dword, 3, 31, local)?;
        a.store(Width::Dword, 3, 19, 8 * index)?;
    }
    a.load(Width::Dword, 3, 31, N_EPSILON)?;
    a.store(Width::Word, 3, 19, RUN_ARG_EPSILON)?;
    a.mov_imm64(20, 0)?;
    a.bl(runs_entry)?;
    norm_phase(&mut a, Some(1))?;
    // Cache lines: the DMA reads the rows and the runs, and writes the output.
    a.load(Width::Dword, 25, 31, N_GROUP)?;
    a.load(Width::Dword, 26, 31, N_ROWB)?;
    a.mul_reg64(27, 25, 26)?;
    a.load(Width::Dword, 1, 31, N_IN)?;
    lines(&mut a, DC_CVAC, 1, 27)?;
    a.load(Width::Dword, 1, 31, N_OUT)?;
    lines(&mut a, DC_CIVAC, 1, 27)?;
    run_set(&mut a, 1)?;
    a.load(Width::Dword, 25, 31, N_GROUP)?;
    a.lsl_imm64(2, 25, INVERSE_RUN_BYTES.trailing_zeros() as u8)?;
    lines(&mut a, DC_CVAC, 1, 2)?;
    // The previous batch retires before the descriptors change hands; its
    // output lines leave the cache.
    let ready = a.label();
    a.load(Width::Dword, 1, 31, N_PENDING)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, ready)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.load(Width::Dword, 1, 31, N_PREV_OUT)?;
    a.load(Width::Dword, 27, 31, N_PREV_BYTES)?;
    lines(&mut a, DC_IVAC, 1, 27)?;
    a.bind(ready)?;
    // Descriptors: X24 rows, X25 inverse runs, X26 gamma, X27 results.
    a.load(Width::Dword, 1, 31, N_REGION)?;
    for (index, register) in [24_u8, 25, 26, 27].into_iter().enumerate() {
        a.add_imm64(register, 1, (R_DESCRIPTORS + 256 * index as u64) as u16)?;
    }
    a.load(Width::Dword, 3, 31, N_GROUP)?;
    a.load(Width::Dword, 4, 31, N_UNITS)?;
    a.load(Width::Dword, 5, 31, N_ROWB)?;
    a.mov_imm64(6, FRAGMENT)?;
    a.mov_imm64(17, SLICE_STRIDE)?;
    a.load(Width::Dword, 1, 31, N_IN)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(NX))?;
    slice_descriptor(&mut a, 24, 1, 2, 4, 6, 6, 3, 5, 17)?;
    // Inverse runs: 2W fragments of the row's 256-byte run.
    run_set(&mut a, 1)?;
    a.load(Width::Dword, 3, 31, N_GROUP)?;
    a.load(Width::Dword, 4, 31, N_UNITS)?;
    a.mov_imm64(6, FRAGMENT)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(NI))?;
    a.add_reg64(23, 4, 4)?;
    slice_descriptor(&mut a, 25, 1, 2, 23, 31, 6, 3, 6, 17)?;
    // Gamma: the same W fragments into every slice.
    a.load(Width::Dword, 1, 31, N_GAMMA)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(NG))?;
    slice_descriptor(&mut a, 26, 1, 2, 4, 6, 6, 3, 31, 17)?;
    // Results: slice Z → output rows.
    a.load(Width::Dword, 5, 31, N_ROWB)?;
    a.mov_imm64(1, SLICE_WINDOW + u64::from(NZ))?;
    a.load(Width::Dword, 2, 31, N_OUT)?;
    slice_descriptor(&mut a, 27, 1, 2, 4, 6, 6, 3, 17, 5)?;
    norm_phase(&mut a, Some(2))?;
    // LOADSFR operands: X4 page table, X9/X21/X28/X29 Main copies.
    a.adr(4, page_table)?;
    a.mov_imm64(10, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 4, 10)?;
    a.load(Width::Dword, 1, 31, N_REGION)?;
    a.mov_imm64(10, 0xff_1000_a500_0000)?;
    let mains = [9_u8, 21, 28, 29];
    for (index, &register) in mains.iter().enumerate() {
        a.mov_imm64(2, R_MAINS + MAIN_STEP * index as u64)?;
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
    ];
    for (index, &register) in mains.iter().enumerate() {
        commands.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
        if index % 2 == 1 { commands.push(branch); }
        commands.extend(exec);
    }
    commands.extend([(dma, lead(27)), (wait_dma, empty)]);
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_timeout(&commands, 11, [12, 13, 14, 15], Some(stalled))?;
    norm_phase(&mut a, Some(3))?;
    // The batch is in flight: its output lines drop once it retires.
    a.load(Width::Dword, 25, 31, N_GROUP)?;
    a.load(Width::Dword, 26, 31, N_ROWB)?;
    a.mul_reg64(27, 25, 26)?;
    a.load(Width::Dword, 1, 31, N_OUT)?;
    a.store(Width::Dword, 1, 31, N_PREV_OUT)?;
    a.store(Width::Dword, 27, 31, N_PREV_BYTES)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, N_PENDING)?;
    for local in [N_IN, N_OUT] {
        a.load(Width::Dword, 1, 31, local)?;
        a.add_reg64(1, 1, 27)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, N_LEFT)?;
    a.sub_reg64(1, 1, 25)?;
    a.store(Width::Dword, 1, 31, N_LEFT)?;
    a.load(Width::Dword, 1, 31, N_PARITY)?;
    a.mov_imm64(2, 1)?;
    a.eor_reg64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, N_PARITY)?;
    a.b(next_group)?;

    a.bind(finished)?;
    // The last batch retires and its output lines drop.
    let drained = a.label();
    a.load(Width::Dword, 1, 31, N_PENDING)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, drained)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.load(Width::Dword, 1, 31, N_PREV_OUT)?;
    a.load(Width::Dword, 27, 31, N_PREV_BYTES)?;
    lines(&mut a, DC_IVAC, 1, 27)?;
    norm_phase(&mut a, Some(4))?;
    a.bind(drained)?;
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
    a.release_stack(R_FRAME)?;
    a.ret(30)?;
    // The core bodies, 256-byte aligned: the whole ranged body returns to
    // the caller itself; the inverse routine returns here.
    while a.word_count() % 64 != 0 { a.emit_word(0xd503_201f); }
    a.bind(core_entry)?;
    for word in core.bytes.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    while a.word_count() % 64 != 0 { a.emit_word(0xd503_201f); }
    a.bind(runs_entry)?;
    for word in runs.bytes.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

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
    use crate::native_core::{dup_lane, three};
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
    // Core: eight rows a block, each row's square sum in the source's lane
    // order (rows 0..3 into v22, rows 4..7 into v23), then the inverse and a
    // 256-byte run of it per row.
    a.load(Width::Dword, 21, 31, N_IN)?;
    a.load(Width::Dword, 26, 31, N_ROWB)?;
    a.load(Width::Dword, 22, 31, N_WIDTH)?;
    a.load(Width::Dword, 28, 31, N_REGION)?;
    a.mov_imm64(1, N_PATTERNS)?;
    a.add_reg64(28, 28, 1)?;
    let (next_block, sums_done) = (a.label(), a.label());
    // Row pointers: rows 0..3 in X1..X4, rows 4..7 in X6..X9.
    let pointers = [1_u8, 2, 3, 4, 6, 7, 8, 9];
    a.bind(next_block)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, sums_done)?;
    a.mov_imm64(10, 8)?;
    a.cmp_reg64(25, 10)?;
    a.csel64(27, 25, 10, Condition::Cc)?;
    a.sub_imm64(11, 27, 1)?;
    for (row, &pointer) in pointers.iter().enumerate() {
        // Row min(row, n - 1) of the block.
        a.mov_imm64(10, row as u64)?;
        a.cmp_reg64(10, 11)?;
        a.csel64(10, 10, 11, Condition::Cc)?;
        a.mul_reg64(10, 10, 26)?;
        a.add_reg64(pointer, 21, 10)?;
    }
    crate::native_core::lane_square_sums(&mut a, &pointers[..4], 22, 22)?;
    crate::native_core::lane_square_sums(&mut a, &pointers[4..], 22, 23)?;
    for (sums, inverse) in [(22_u8, 16_u8), (23, 17)] {
        a.emit_word(three(0x6e20_fc00, inverse, sums, 20)); // fdiv = sum / width
        a.emit_word(three(0x4e20_d400, inverse, inverse, 19)); // fadd += epsilon
        a.emit_word(three(0x6ea1_f800, inverse, inverse, 0)); // fsqrt
        a.emit_word(three(0x6e20_fc00, inverse, 21, inverse)); // fdiv = 1 / value
    }
    for row in 0..8_u8 {
        dup_lane(&mut a, 18, 16 + row / 4, row % 4);
        for step in 0..16_u32 {
            // str q18, [x28, #(256·row + 16·step)]
            let offset = 256 * u32::from(row) + 16 * step;
            a.emit_word(0x3d80_0000 | ((offset / 16) << 10) | (28 << 5) | 18);
        }
    }
    a.add_imm64(28, 28, 2048)?;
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

// Pair rotations (RoPE) of row groups on the lead PE's slices. Slice r holds
// row r of a batch of at most PAIR_ROWS rows: the BF16 row X, the row with
// the halves of every group swapped (Xs) and two coefficient rows, each
// pair's (a, d) and (b, c) repeated for every group (K1, K2). The FMA
// multiplies X·K1 and Xs·K2 into FP32 runs; Clip Add sums them and Commit
// rounds once to BF16, the source's `bf16(l·a + r·b)` and `bf16(l·c + r·d)`:
// a BF16 product is exact in FP32, so the sum is the only rounding before
// the BF16 one.
const PX: u32 = 0;
const PXS: u32 = 0x8000;
const PK1: u32 = 0x1_0000;
const PK2: u32 = 0x1_8000;
const PP1: u32 = 0x2_0000;
const PP2: u32 = 0x3_0000;
const POUT: u32 = 0x4_0000;
/// Rows of one batch: one lead slice each.
const PAIR_ROWS: u64 = 64;
/// Elements below which a call keeps the core body: 8 rows of 896 took
/// 15.6 µs on the slices and 14.3 µs on the core, 64 rows of 128 17.5 µs and
/// 21.4 µs (`benchmarks/rngd-rope-vector-20261003T010100`).
pub const CORE_PAIR_ELEMENTS: u64 = 8192;
/// Units of 128 elements a row holds at most (the FP32 runs' SRAM areas).
const PAIR_UNITS: u64 = 16;
/// Widest row the vector pair body admits, in elements.
pub const PAIR_ROW_ELEMENTS: u64 = PAIR_UNITS * 128;
// Frame words.
const Q_IN: u32 = 96;
const Q_COEF: u32 = 104;
const Q_OUT: u32 = 112;
const Q_PAIRS: u32 = 120;
const Q_GROUPS: u32 = 128;
const Q_LEFT: u32 = 136;
const Q_ROWB: u32 = 144;
const Q_UNITS: u32 = 152;
const Q_BATCH: u32 = 160;
const Q_REGION: u32 = 168;
const Q_KB: u32 = 176;
// Region: six descriptors, three Main images, the K1 and K2 staging rows.
const QR_DESCRIPTORS: u64 = 0;
const QR_MAINS: u64 = 1536;
const QR_K1: u64 = QR_MAINS + 3 * MAIN_STEP + 256 - (QR_MAINS + 3 * MAIN_STEP) % 256;
const PAIR_KB: u64 = 256;
const QR_K2: u64 = QR_K1 + PAIR_ROWS * PAIR_KB;
const QR_BYTES: u32 = (QR_K2 + PAIR_ROWS * PAIR_KB) as u32;
const Q_FRAME: u32 = LOCALS + 256 + QR_BYTES;
/// Native stack of the pair-rotation body and its core fallback.
pub const PAIR_STACK_BYTES: usize = Q_FRAME as usize + 160;

/// The descriptor at X{at}: X{src} → X{dst} in fragments of X{fragment}
/// bytes, over two axes `(count, source stride, destination stride)` of
/// registers. Then clean it. Uses X7..X10.
fn axes_descriptor(a: &mut RngdAssembler, at: u8, src: u8, dst: u8, fragment: u8,
    axes: [(u8, u8, u8); 2]) -> Result<(), String>
{
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, at, offset)?;
    }
    a.store(Width::Dword, src, at, 0x10)?;
    a.store(Width::Dword, dst, at, 0x18)?;
    a.mov_imm64(7, 1)?;
    for (limits, strides, side) in [(0x20_u32, 0x30_u32, 1_usize), (0x50, 0x60, 2)] {
        for axis in 0..8_u32 {
            let register = match axis { 1 => axes[0].0, 2 => axes[1].0, _ => 7 };
            a.store(Width::Half, register, at, limits + 2 * axis)?;
        }
        a.store(Width::Word, fragment, at, strides)?;
        let pick = |axis: (u8, u8, u8)| if side == 1 { axis.1 } else { axis.2 };
        a.store(Width::Word, pick(axes[0]), at, strides + 4)?;
        a.store(Width::Word, pick(axes[1]), at, strides + 8)?;
    }
    a.mov_imm64(7, 256)?;
    lines(a, DC_CVAC, at, 7)
}

/// `transform_rows(input, coefficients, output, pairs, groups, rows)` with
/// the products and sums on the vector units. Rows on 256-byte boundaries
/// with local coefficients, whole 128-element units of at most PAIR_UNITS
/// per row and halves of whole 32-byte pieces within 128 bytes take the
/// slices when the rows sit in HBM, or in the PE-local window with at least
/// CORE_PAIR_ELEMENTS elements; every other call takes the core body.
pub fn emit_pair_rows(arguments: crate::native_core::PairArguments, rows: u32)
    -> Result<NativeDeviceTask, String>
{
    let core = crate::native_core::emit_pairwise_rows(arguments, Some(rows))?;
    let mut a = RngdAssembler::new();
    let (core_entry, returned, stalled, next_batch, finished, skip) =
        (a.label(), a.label(), a.label(), a.label(), a.label(), a.label());
    a.b(skip)?;
    let mut main_bytes = Vec::new();
    let product = |first: u32, second: u32, target: u32| -> Result<MainSfrImage, String> {
        // BF16 runs widened at fetch; FP32 results in 32-byte packets.
        let mut main = pair_main(Pair::Mul, false, first, second, target)?;
        main.set_u8(0x10c, 32)?;
        main.set_u8(0x10d, 32)?;
        main.set_i32(0x120, 32)?;
        main.set_u16(0x1c2, 0)?;
        Ok(main)
    };
    for main in [product(PX, PK1, PP1)?, product(PXS, PK2, PP2)?,
        pair_main(Pair::Add, true, PP1, PP2, POUT)?] {
        main_bytes.extend_from_slice(main.bytes());
        main_bytes.resize(main_bytes.len().next_multiple_of(MAIN_STEP as usize), 0);
    }
    let main_data = a.append_data_aligned(&main_bytes, 16)?;
    let page_table = a.append_data_aligned(&sram_page_table(), 64)?;
    a.bind(skip)?;
    // Admission on X1 input, X2 coefficients, X3 output, X4 pairs, X5 groups,
    // X6 rows.
    for (slot, register) in [(arguments.input, 1_u8), (arguments.coefficients, 2),
        (arguments.output, 3)] {
        a.load(Width::Dword, register, 19, slot * 8)?;
        a.add_reg64(register, 20, register)?;
    }
    a.load(Width::Dword, 4, 19, arguments.pairs * 8)?;
    a.load(Width::Dword, 5, 19, arguments.groups * 8)?;
    a.load(Width::Dword, 6, 19, rows * 8)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, core_entry)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Eq, core_entry)?;
    // Half rows of whole 32-byte pieces, a coefficient row within 128 bytes.
    a.mov_imm64(7, 15)?;
    a.and_reg64(7, 4, 7)?;
    a.cmp_imm64(7, 0)?;
    a.b_cond(Condition::Ne, core_entry)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Eq, core_entry)?;
    a.cmp_imm64(4, (PAIR_KB / 4) as u16)?;
    a.b_cond(Condition::Hi, core_entry)?;
    // Row width groups·2·pairs: whole units, at most PAIR_UNITS.
    a.mul_reg64(7, 4, 5)?;
    a.lsl_imm64(7, 7, 1)?;
    a.mov_imm64(8, 127)?;
    a.and_reg64(8, 7, 8)?;
    a.cmp_imm64(8, 0)?;
    a.b_cond(Condition::Ne, core_entry)?;
    a.lsr_imm64(8, 7, 7)?;
    a.cmp_imm64(8, PAIR_UNITS as u16)?;
    a.b_cond(Condition::Hi, core_entry)?;
    // Coefficients stay local: the core splits them per row. Rows in HBM
    // (input and output alike) take the slices at every size; local rows
    // below CORE_PAIR_ELEMENTS keep the core body.
    let (local_rows, admitted) = (a.label(), a.label());
    a.mov_imm64(10, LOCAL_WINDOW)?;
    a.cmp_reg64(2, 10)?;
    a.b_cond(Condition::Cs, core_entry)?;
    a.cmp_reg64(1, 10)?;
    a.b_cond(Condition::Cc, local_rows)?;
    a.cmp_reg64(3, 10)?;
    a.b_cond(Condition::Cc, core_entry)?;
    a.b(admitted)?;
    a.bind(local_rows)?;
    a.cmp_reg64(3, 10)?;
    a.b_cond(Condition::Cs, core_entry)?;
    a.mul_reg64(9, 7, 6)?;
    a.mov_imm64(10, CORE_PAIR_ELEMENTS)?;
    a.cmp_reg64(9, 10)?;
    a.b_cond(Condition::Cc, core_entry)?;
    a.bind(admitted)?;
    a.orr_reg64(9, 1, 3)?;
    a.mov_imm64(10, FRAGMENT - 1)?;
    a.and_reg64(9, 9, 10)?;
    a.cmp_imm64(9, 0)?;
    a.b_cond(Condition::Ne, core_entry)?;

    a.reserve_stack(Q_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (register, local) in [(1_u8, Q_IN), (2, Q_COEF), (3, Q_OUT), (4, Q_PAIRS), (5, Q_GROUPS),
        (6, Q_LEFT), (8, Q_UNITS)] {
        a.store(Width::Dword, register, 31, local)?;
    }
    a.lsl_imm64(7, 7, 1)?;
    a.store(Width::Dword, 7, 31, Q_ROWB)?;
    a.lsl_imm64(7, 4, 2)?;
    a.store(Width::Dword, 7, 31, Q_KB)?;
    a.add_imm64(1, 31, (LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, Q_REGION)?;
    // Main copies at region + QR_MAINS, patched for the row's units.
    a.adr(1, main_data)?;
    a.load(Width::Dword, 2, 31, Q_REGION)?;
    a.add_imm64(2, 2, QR_MAINS as u16)?;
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
        a.load(Width::Dword, 23, 31, Q_REGION)?;
        a.mov_imm64(1, QR_MAINS + MAIN_STEP * index)?;
        a.add_reg64(23, 23, 1)?;
        a.load(Width::Dword, 3, 31, Q_UNITS)?;
        pair_patch(&mut a)?;
        clean(&mut a, 23, MAIN_BYTES)?;
    }

    a.bind(next_batch)?;
    a.load(Width::Dword, 25, 31, Q_LEFT)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.mov_imm64(1, PAIR_ROWS)?;
    a.cmp_reg64(25, 1)?;
    a.csel64(25, 25, 1, Condition::Cc)?;
    a.store(Width::Dword, 25, 31, Q_BATCH)?;
    // Coefficient rows: per row, the pairs' (a | d) and (b | c) halves,
    // eight pairs a step (ld4 splits a, b, c, d).
    let (row, row_done, step) = (a.label(), a.label(), a.label());
    a.load(Width::Dword, 1, 31, Q_COEF)?;
    a.load(Width::Dword, 2, 31, Q_REGION)?;
    a.mov_imm64(3, QR_K1)?;
    a.add_reg64(2, 2, 3)?;
    a.mov_imm64(3, QR_K2 - QR_K1)?;
    a.add_reg64(3, 2, 3)?;
    a.load(Width::Dword, 4, 31, Q_PAIRS)?;
    a.lsl_imm64(5, 4, 1)?;
    a.mov_reg64(6, 25)?;
    a.bind(row)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, row_done)?;
    // X7 a/b destination, X8 d/c destination (pairs elements on).
    a.mov_reg64(7, 2)?;
    a.add_reg64(8, 2, 5)?;
    a.mov_reg64(9, 3)?;
    a.add_reg64(10, 3, 5)?;
    a.lsr_imm64(11, 4, 3)?;
    a.bind(step)?;
    a.emit_word(0x4cdf_0420); // ld4 {v0.8h-v3.8h}, [x1], #64
    a.emit_word(0x3c81_04e0); // str q0, [x7], #16  (a)
    a.emit_word(0x3c81_0503); // str q3, [x8], #16  (d)
    a.emit_word(0x3c81_0521); // str q1, [x9], #16  (b)
    a.emit_word(0x3c81_0542); // str q2, [x10], #16 (c)
    a.sub_imm64(11, 11, 1)?;
    a.cmp_imm64(11, 0)?;
    a.b_cond(Condition::Ne, step)?;
    a.add_imm64(2, 2, PAIR_KB as u16)?;
    a.add_imm64(3, 3, PAIR_KB as u16)?;
    a.sub_imm64(6, 6, 1)?;
    a.b(row)?;
    a.bind(row_done)?;
    // Cache lines: the DMA reads the rows and the coefficient rows, and
    // writes the output rows.
    a.load(Width::Dword, 26, 31, Q_ROWB)?;
    a.mul_reg64(27, 25, 26)?;
    a.load(Width::Dword, 1, 31, Q_IN)?;
    lines(&mut a, DC_CVAC, 1, 27)?;
    a.load(Width::Dword, 1, 31, Q_OUT)?;
    lines(&mut a, DC_CIVAC, 1, 27)?;
    a.load(Width::Dword, 1, 31, Q_REGION)?;
    a.mov_imm64(2, QR_K1)?;
    a.add_reg64(1, 1, 2)?;
    a.mov_imm64(2, 2 * PAIR_ROWS * PAIR_KB)?;
    lines(&mut a, DC_CVAC, 1, 2)?;
    // Descriptors X21..X26: X, Xs right halves, Xs left halves, K1, K2, out.
    a.load(Width::Dword, 1, 31, Q_REGION)?;
    for (index, register) in [21_u8, 22, 23, 24, 26, 27].into_iter().enumerate() {
        a.add_imm64(register, 1, (QR_DESCRIPTORS + 256 * index as u64) as u16)?;
    }
    // X11 units, X12 rows, X13 row bytes, X14 slice stride, X15 256, X16
    // groups, X17 half bytes, X18 group bytes, X19 coefficient row bytes.
    a.load(Width::Dword, 11, 31, Q_UNITS)?;
    a.mov_reg64(12, 25)?;
    a.load(Width::Dword, 13, 31, Q_ROWB)?;
    a.mov_imm64(14, SLICE_STRIDE)?;
    a.mov_imm64(15, FRAGMENT)?;
    a.load(Width::Dword, 16, 31, Q_GROUPS)?;
    a.load(Width::Dword, 17, 31, Q_PAIRS)?;
    a.lsl_imm64(17, 17, 1)?;
    a.lsl_imm64(18, 17, 1)?;
    a.mov_imm64(19, PAIR_KB)?;
    a.load(Width::Dword, 1, 31, Q_IN)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(PX))?;
    axes_descriptor(&mut a, 21, 1, 2, 15, [(11, 15, 15), (12, 13, 14)])?;
    a.load(Width::Dword, 1, 31, Q_IN)?;
    a.add_reg64(1, 1, 17)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(PXS))?;
    axes_descriptor(&mut a, 22, 1, 2, 17, [(16, 18, 18), (12, 13, 14)])?;
    a.load(Width::Dword, 1, 31, Q_IN)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(PXS))?;
    a.add_reg64(2, 2, 17)?;
    axes_descriptor(&mut a, 23, 1, 2, 17, [(16, 18, 18), (12, 13, 14)])?;
    for (register, staging, sram) in [(24_u8, QR_K1, PK1), (26, QR_K2, PK2)] {
        a.load(Width::Dword, 1, 31, Q_REGION)?;
        a.mov_imm64(2, staging)?;
        a.add_reg64(1, 1, 2)?;
        a.mov_imm64(2, SLICE_WINDOW + u64::from(sram))?;
        axes_descriptor(&mut a, register, 1, 2, 18, [(16, 31, 18), (12, 19, 14)])?;
    }
    a.mov_imm64(1, SLICE_WINDOW + u64::from(POUT))?;
    a.load(Width::Dword, 2, 31, Q_OUT)?;
    axes_descriptor(&mut a, 27, 1, 2, 15, [(11, 15, 15), (12, 14, 13)])?;
    a.load(Width::Dword, 19, 31, 0)?;
    // LOADSFR operands: X4 page table, X9/X28/X29 Main copies.
    a.adr(4, page_table)?;
    a.mov_imm64(10, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 4, 10)?;
    a.load(Width::Dword, 1, 31, Q_REGION)?;
    a.mov_imm64(10, 0xff_1000_a500_0000)?;
    let mains = [9_u8, 28, 29];
    for (index, &register) in mains.iter().enumerate() {
        a.mov_imm64(2, QR_MAINS + MAIN_STEP * index as u64)?;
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
    ];
    // The five input runs go out on their own tags ahead of the first Main
    // image, and the waits follow, so the transfers and the load overlap.
    let inputs = [21_u8, 22, 23, 24, 26];
    for (index, &register) in inputs.iter().enumerate() {
        a.mov_imm64(10, (1 + index as u64) << 40)?;
        a.orr_reg64(register, register, 10)?;
        commands.push((dma, lead(register)));
    }
    for (index, &register) in mains.iter().enumerate() {
        commands.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
        commands.push(branch);
        if index == 0 {
            for tag in 1..=inputs.len() as u16 {
                commands.push((TucCommand::wait(false, 1, tag), empty));
            }
        }
        commands.extend(exec);
    }
    commands.extend([(dma, lead(27)), (wait_dma, empty)]);
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(stalled))?;
    // The DMA wrote local output lines; drop the core's copies.
    a.load(Width::Dword, 25, 31, Q_BATCH)?;
    a.load(Width::Dword, 26, 31, Q_ROWB)?;
    a.mul_reg64(27, 25, 26)?;
    a.load(Width::Dword, 1, 31, Q_OUT)?;
    lines(&mut a, DC_IVAC, 1, 27)?;
    for local in [Q_IN, Q_OUT] {
        a.load(Width::Dword, 1, 31, local)?;
        a.add_reg64(1, 1, 27)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, Q_KB)?;
    a.mul_reg64(1, 1, 25)?;
    a.lsl_imm64(1, 1, 1)?;
    a.load(Width::Dword, 2, 31, Q_COEF)?;
    a.add_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, Q_COEF)?;
    a.load(Width::Dword, 1, 31, Q_LEFT)?;
    a.sub_reg64(1, 1, 25)?;
    a.store(Width::Dword, 1, 31, Q_LEFT)?;
    a.b(next_batch)?;

    a.bind(finished)?;
    a.mov_imm64(0, 0)?;
    a.b(returned)?;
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
    a.release_stack(Q_FRAME)?;
    a.ret(30)?;
    // The core body, 256-byte aligned; it returns to the caller itself.
    while a.word_count() % 64 != 0 { a.emit_word(0xd503_201f); }
    a.bind(core_entry)?;
    for word in core.bytes.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}
