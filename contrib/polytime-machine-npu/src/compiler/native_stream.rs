//! Elementwise arrays streamed through the vector units of a fused PE group.
//!
//! Every slice holds a contiguous run of each operand in its SRAM, and one
//! fetch → vector → commit pass per run writes the slice's results back to
//! back. The runs cover whole 128-element units; the remaining elements take
//! the core SIMD body of [`crate::compiler::native_core`].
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

use crate::compiler::{device::{NativeDeviceTask, sram_page_table},
    isa::{Condition, MainSfrImage, RngdAssembler, TucCommand, TucOperand, Width}};

/// Streamed elementwise operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Stream {
    /// `bf16(x · 1/(1 + exp(-x)))` of FP32 `x`.
    SiluF32ToBf16,
    /// `bf16(a · b)` of BF16 `a` and `b`.
    MulBf16,
    /// `bf16(a + b)` of FP32 `a` and BF16 `b`.
    AddF32Bf16ToBf16,
    /// `bf16(a + b)` of BF16 `a` and `b`.
    AddBf16,
    /// `bf16(bf16(silu(a)) · bf16(b))` of FP32 `a` and `b`.
    SiluProductRoundedF32,
    /// `bf16(bf16(silu(a)) · b)` of FP32 `a` and BF16 `b`.
    SiluProductBf16,
    /// `a + b` of FP32 `a` and `b`.
    AddF32,
    /// `a · b` of FP32 `a` and `b`.
    MulF32,
    /// `bf16(a + b)` of FP32 `a` and `b`.
    AddF32ToBf16,
    /// `bf16(a · b)` of FP32 `a` and `b`.
    MulF32ToBf16,
    /// FP32 `a` of BF16 `a`.
    WidenBf16,
    /// `bf16(a)` of FP32 `a`.
    NarrowF32,
    /// `a + b` of FP32 `a` and BF16 `b`.
    AddF32Bf16ToF32,
    /// `1 / (1 + exp(-a))` of FP32 `a`, the FPU sigmoid.
    SigmoidF32,
    /// `exp(a)` of FP32 `a`, the Exp unit.
    ExpF32,
}

/// Every stream, in engine order.
pub const STREAMS: [Stream; 15] = [Stream::SiluF32ToBf16, Stream::MulBf16, Stream::AddF32Bf16ToBf16,
    Stream::AddBf16, Stream::SiluProductRoundedF32, Stream::SiluProductBf16, Stream::AddF32, Stream::MulF32,
    Stream::AddF32ToBf16, Stream::MulF32ToBf16, Stream::WidenBf16, Stream::NarrowF32, Stream::AddF32Bf16ToF32,
    Stream::SigmoidF32, Stream::ExpF32];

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
    pub fn for_elementwise(operation: crate::compiler::native_core::Elementwise) -> Option<Self> {
        use crate::compiler::native_core::Elementwise;
        match operation {
            Elementwise::SiluF32ToBf16 => Some(Self::SiluF32ToBf16),
            Elementwise::MulBf16 => Some(Self::MulBf16),
            Elementwise::AddF32Bf16ToBf16 => Some(Self::AddF32Bf16ToBf16),
            Elementwise::AddBf16 => Some(Self::AddBf16),
            Elementwise::SiluProductRoundedF32 => Some(Self::SiluProductRoundedF32),
            Elementwise::SiluProductBf16 => Some(Self::SiluProductBf16),
            _ => None,
        }
    }

    pub fn input_count(self) -> usize {
        match self {
            Self::SiluF32ToBf16 | Self::WidenBf16 | Self::NarrowF32 | Self::SigmoidF32 | Self::ExpF32 => 1,
            _ => 2,
        }
    }
    /// Element bytes of input `input`.
    pub fn element(self, input: usize) -> u64 {
        match (self, input) {
            (Self::SiluF32ToBf16, _) | (Self::AddF32Bf16ToBf16, 0)
            | (Self::SiluProductRoundedF32, _) | (Self::SiluProductBf16, 0)
            | (Self::AddF32 | Self::MulF32 | Self::AddF32ToBf16 | Self::MulF32ToBf16 | Self::NarrowF32, _)
            | (Self::AddF32Bf16ToF32, 0) | (Self::SigmoidF32 | Self::ExpF32, _) => 4,
            _ => 2,
        }
    }
    /// Element bytes of the output.
    pub fn output_element(self) -> u64 {
        match self {
            Self::AddF32 | Self::MulF32 | Self::WidenBf16 | Self::AddF32Bf16ToF32 | Self::SigmoidF32
                | Self::ExpF32 => 4,
            _ => 2,
        }
    }
    /// Slice SRAM offsets of the operand runs.
    fn input_sram(self, input: usize) -> u32 {
        match self {
            Self::SiluF32ToBf16 => 0,
            Self::MulBf16 | Self::AddBf16 => input as u32 * 0x2_0000,
            Self::AddF32Bf16ToBf16 => input as u32 * 0x4_0000,
            Self::SiluProductRoundedF32 | Self::SiluProductBf16 => input as u32 * 0x2_0000,
            Self::AddF32 | Self::MulF32 | Self::AddF32ToBf16 | Self::MulF32ToBf16 => input as u32 * 0x2_0000,
            Self::WidenBf16 | Self::NarrowF32 => 0,
            Self::AddF32Bf16ToF32 => input as u32 * 0x1_0000,
            Self::SigmoidF32 | Self::ExpF32 => 0,
        }
    }
    /// FP32 copy of the BF16 run of the sum; BF16 SiLU run of the product.
    fn widened_sram(self) -> u32 {
        match self {
            Self::SiluProductRoundedF32 | Self::SiluProductBf16 => 0x4_0000,
            _ => 0x2_0000,
        }
    }
    /// FP32 copy of the BF16 run of [`Self::AddF32Bf16ToF32`].
    fn widened_f32_sram(self) -> u32 { 0x2_0000 }
    /// BF16 copy of the product's right FP32 run.
    fn rounded_sram(self) -> u32 { 0x5_0000 }
    /// The product's results take the left run the SiLU Main has read.
    fn output_sram(self) -> u32 {
        match self {
            Self::AddF32Bf16ToBf16 | Self::SiluProductBf16 => 0x5_0000,
            Self::SiluProductRoundedF32 => 0,
            Self::WidenBf16 | Self::NarrowF32 => 0x2_0000,
            Self::AddF32Bf16ToF32 => 0x3_0000,
            Self::SigmoidF32 | Self::ExpF32 => 0x2_0000,
            _ => 0x4_0000,
        }
    }
    /// Units per slice and pass: every run fits its SRAM area.
    fn max_units(self) -> u64 {
        match self {
            Self::AddF32Bf16ToBf16 | Self::SiluProductRoundedF32 | Self::SiluProductBf16 | Self::AddF32
                | Self::MulF32 | Self::AddF32ToBf16 | Self::MulF32ToBf16 | Self::WidenBf16
                | Self::NarrowF32 | Self::SigmoidF32 | Self::ExpF32 => 256,
            Self::AddF32Bf16ToF32 => 128,
            _ => 512,
        }
    }
    fn core(self) -> crate::compiler::native_core::Elementwise {
        match self {
            Self::SiluF32ToBf16 => crate::compiler::native_core::Elementwise::SiluF32ToBf16,
            Self::MulBf16 => crate::compiler::native_core::Elementwise::MulBf16,
            Self::AddBf16 => crate::compiler::native_core::Elementwise::AddBf16,
            Self::AddF32Bf16ToBf16 => crate::compiler::native_core::Elementwise::AddF32Bf16ToBf16,
            Self::SiluProductRoundedF32 => crate::compiler::native_core::Elementwise::SiluProductRoundedF32,
            Self::SiluProductBf16 => crate::compiler::native_core::Elementwise::SiluProductBf16,
            Self::AddF32 => crate::compiler::native_core::Elementwise::AddF32,
            Self::MulF32 => crate::compiler::native_core::Elementwise::MulF32,
            Self::AddF32ToBf16 => crate::compiler::native_core::Elementwise::AddF32ToBf16,
            Self::MulF32ToBf16 => crate::compiler::native_core::Elementwise::MulF32ToBf16,
            Self::WidenBf16 => crate::compiler::native_core::Elementwise::WidenBf16,
            Self::NarrowF32 => crate::compiler::native_core::Elementwise::NarrowF32,
            Self::AddF32Bf16ToF32 => crate::compiler::native_core::Elementwise::AddF32Bf16ToF32,
            Self::SigmoidF32 => crate::compiler::native_core::Elementwise::SigmoidF32,
            Self::ExpF32 => crate::compiler::native_core::Elementwise::ExpF32,
        }
    }
    /// Main images of one pass, executed in order.
    fn main_count(self) -> usize {
        match self {
            Self::AddF32Bf16ToBf16 | Self::SiluProductBf16 | Self::AddF32Bf16ToF32 => 2,
            Self::SiluProductRoundedF32 => 3,
            _ => 1,
        }
    }
    /// Main `+0x230` branch word the batch writes after the image of Main `main`.
    fn branch(self, main: usize) -> Option<u64> {
        match (self, main) {
            (Self::MulBf16 | Self::AddBf16, 0) | (Self::AddF32Bf16ToBf16, 1)
            | (Self::SiluProductRoundedF32, 2) | (Self::SiluProductBf16, 1)
            | (Self::AddF32 | Self::MulF32 | Self::AddF32ToBf16 | Self::MulF32ToBf16, 0)
            | (Self::AddF32Bf16ToF32, 1) => Some(BRANCH_COUNT16),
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
const R_ARGS: u64 = 7168;
const REGION_BYTES: u32 = 7680;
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

/// One-unit Main: FP32 32-byte flits from the run at `source` through the FP
/// route `route` (a unit's source selectors, `+0x338`) with `word` the
/// unit's operation word at `unit`, committed as FP32 32-byte packets at
/// `target`.
fn unary_main(route: u32, unit: usize, word: u32, source: u32, target: u32) -> Result<MainSfrImage, String> {
    let mut main = MainSfrImage::zeroed();
    common_main(&mut main)?;
    main.set_u32(0x18, source)?;
    main.set_u8(0x1c, 32)?;
    main.set_i32(0x30, 32)?;
    main.set_i32(0x34, 32)?;
    main.set_u16(0x54, 8)?;
    main.set_u32(0x108, target)?;
    main.set_u8(0x10c, 32)?;
    main.set_u8(0x10d, 32)?;
    main.set_i32(0x120, 32)?;
    main.set_u32(0x338, route)?;
    main.set_u32(unit, word)?;
    main.set_u8(0x454, 0)?;
    main.set_u8(0x455, 0)?;
    Ok(main)
}

/// Pass-through Main: the FP32 run at `source` enters as 32-byte flits and
/// Commit rounds each to a 16-byte BF16 packet at `target`.
fn narrow_main(source: u32, target: u32) -> Result<MainSfrImage, String> {
    let mut main = MainSfrImage::zeroed();
    common_main(&mut main)?;
    main.set_u32(0x18, source)?;
    main.set_u8(0x1c, 32)?;
    main.set_i32(0x30, 32)?;
    main.set_i32(0x34, 32)?;
    main.set_u16(0x54, 8)?;
    main.set_u8(0x100, 1)?;
    main.set_u32(0x108, target)?;
    main.set_u8(0x10c, 32)?;
    main.set_u8(0x10d, 16)?;
    main.set_u32(0x338, 0x0060_0000)?;
    // Operands come from the fetched run alone.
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
    silu_main_at(stream.input_sram(0), stream.output_sram())
}

/// [`silu_main`] from the FP32 run at `source` into BF16 packets at `target`.
fn silu_main_at(source: u32, target: u32) -> Result<MainSfrImage, String> {
    let mut main = MainSfrImage::zeroed();
    common_main(&mut main)?;
    main.set_u16(0x24e, 0xf001)?;
    main.set_u32(0x380, 0x0001_0021)?;
    main.set_u32(0x384, 0x00f0_0000)?;
    main.set_u8(0x44c, 0x0d)?; // reader 4: FpMul0
    main.set_u8(0x44d, 0x13)?; // writer 5: SplitLayer
    // 32-byte FP32 flits; Commit rounds each to a 16-byte BF16 packet.
    main.set_u32(0x18, source)?;
    main.set_u8(0x1c, 32)?;
    main.set_i32(0x30, 32)?;
    main.set_i32(0x34, 32)?;
    main.set_u16(0x54, 8)?;
    main.set_u8(0x100, 1)?;
    main.set_u32(0x108, target)?;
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
        (Stream::SiluProductRoundedF32, 0) => silu_main_at(stream.input_sram(0),
            stream.widened_sram()),
        (Stream::SiluProductRoundedF32, 1) => narrow_main(stream.input_sram(1),
            stream.rounded_sram()),
        (Stream::SiluProductRoundedF32, _) => pair_main(Pair::Mul, false, stream.widened_sram(),
            stream.rounded_sram(), stream.output_sram()),
        (Stream::SiluProductBf16, 0) => silu_main_at(stream.input_sram(0), stream.widened_sram()),
        // The BF16 run leads: the alternating fetch steps forward to the SiLU run.
        (Stream::SiluProductBf16, _) => pair_main(Pair::Mul, false, stream.input_sram(1),
            stream.widened_sram(), stream.output_sram()),
        (Stream::AddF32, _) => pair_main_f32(Pair::Add, stream.input_sram(0), stream.input_sram(1),
            stream.output_sram()),
        (Stream::MulF32, _) => pair_main_f32(Pair::Mul, stream.input_sram(0), stream.input_sram(1),
            stream.output_sram()),
        (Stream::AddF32ToBf16, _) => pair_main(Pair::Add, true, stream.input_sram(0), stream.input_sram(1),
            stream.output_sram()),
        (Stream::MulF32ToBf16, _) => pair_main(Pair::Mul, true, stream.input_sram(0), stream.input_sram(1),
            stream.output_sram()),
        (Stream::WidenBf16, _) => widen_main(stream.input_sram(0), stream.output_sram()),
        (Stream::NarrowF32, _) => narrow_main(stream.input_sram(0), stream.output_sram()),
        (Stream::AddF32Bf16ToF32, 0) => widen_main(stream.input_sram(1), stream.widened_f32_sram()),
        (Stream::AddF32Bf16ToF32, _) => pair_main_f32(Pair::Add, stream.input_sram(0), stream.widened_f32_sram(),
            stream.output_sram()),
        (Stream::SigmoidF32, _) => unary_main(0x0020_0060, 0x360, 0xf000_0106, stream.input_sram(0),
            stream.output_sram()),
        (Stream::ExpF32, _) => unary_main(0x0030_0600, 0x378, 0xf000_0101, stream.input_sram(0),
            stream.output_sram()),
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
        (Stream::SiluF32ToBf16, _) | (Stream::SiluProductRoundedF32 | Stream::SiluProductBf16, 0) => {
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
        // The narrowing Main moves the same 16 flits and packets a unit.
        (Stream::AddF32Bf16ToBf16, 0) | (Stream::SiluProductRoundedF32, 1)
            | (Stream::WidenBf16 | Stream::NarrowF32, _) | (Stream::AddF32Bf16ToF32, 0)
            | (Stream::SigmoidF32 | Stream::ExpF32, _) => widen_patch(a),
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
    // stp xzr, xzr, [x22, #offset] per 16 bytes.
    for offset in (0..256_u32).step_by(16) {
        a.emit_word(0xa900_7c1f | ((offset / 8) << 15) | (22 << 5));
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
/// Element bytes of the stream's output.
const P_OUT_ELEMENT: u32 = 360;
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

pub const STACK_BYTES: usize = S_FRAME as usize + crate::compiler::native_core::STACK_BYTES + 64;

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
        let image = TucOperand::Register(match index { 0 => 9, 1 => 25, _ => 26 });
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
            MAIN_STEP * stream.main_count() as u64 / 8, stream.output_element(), 0, 0, 0, 0, 0, 0].to_vec();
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
    a.load(Width::Dword, 1, 25, 72)?;
    a.store(Width::Dword, 1, 31, P_OUT_ELEMENT)?;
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
    // X4..X8 take new values before the pass reads them.
    crate::compiler::native_core::copy_words(&mut a, 1, 2, 3, 8, [4, 5, 6, 7])?;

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
        // Output run: slices → OUT + offset · output element bytes.
        a.load(Width::Dword, 1, 31, P_OUT_SRAM)?;
        a.mov_imm64(7, SLICE_WINDOW)?;
        a.add_reg64(1, 1, 7)?;
        a.load(Width::Dword, 6, 31, P_OUT_ELEMENT)?;
        a.load(Width::Dword, 2, 31, OFFSET)?;
        a.mul_reg64(2, 2, 6)?;
        a.load(Width::Dword, 7, 31, OUT)?;
        a.add_reg64(2, 2, 7)?;
        a.mov_imm64(3, SLICE_STRIDE)?;
        a.load(Width::Dword, 4, 31, UNITS)?;
        a.lsl_imm64(4, 4, 7)?;
        a.mul_reg64(4, 4, 6)?;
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
    // LOADSFR operands: X4 SRAM page table, X9 Main copy, X25 and X26 the
    // second and third Mains.
    a.adr(4, page_table)?;
    a.mov_imm64(24, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 4, 24)?;
    region(&mut a, 9, R_MAIN)?;
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    a.orr_reg64(9, 9, 24)?;
    a.mov_imm64(25, MAIN_STEP)?;
    a.add_reg64(25, 9, 25)?;
    a.mov_imm64(26, MAIN_STEP)?;
    a.add_reg64(26, 25, 26)?;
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
    a.load(Width::Dword, 3, 31, P_OUT_ELEMENT)?;
    a.mul_reg64(3, 1, 3)?;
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
        crate::compiler::native_core::emit_elementwise_local_into(&mut a, stream.core(),
            crate::compiler::native_core::ElementwiseArguments { left: 0,
                right: (stream.input_count() == 2).then_some(1), output: 2, length: 3,
                scalar: ARG_SCALAR }, copy_entry)?;
    }
    crate::compiler::native_core::append_copy(&mut a, copy_entry)?;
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
pub const NORM_STACK_BYTES: usize = N_FRAME as usize + crate::compiler::native_core::NORM_STACK_BYTES + 64;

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
const RUN_SET: u64 = NORM_GROUP * crate::compiler::native_core::INVERSE_RUN_BYTES;
const R_REGION_BYTES: u32 = (R_RUNS + 2 * RUN_SET) as u32;
// Frame words beyond the shared norm words.
const N_PARTIALS: u32 = 168;
const N_MIRRORED: u32 = 176;
const N_EPSILON: u32 = 184;
/// CNTVCT of the last phase mark ([`norm_phase_base`]).
const N_TICKS: u32 = 192;
/// The run set of the group being prepared, 1 while a batch is in flight,
/// and that batch's output span.
const N_PARITY: u32 = 200;
const N_PENDING: u32 = 208;
const N_PREV_OUT: u32 = 216;
const N_PREV_BYTES: u32 = 224;

/// Base address of the telemetry `{count, ticks}` pairs of a profiled
/// compile's ranged RMSNorm bodies: 0 setup, 1 the core's inverse runs, 2
/// cache lines and descriptors, 3 the vector batch, 4 the output lines; the
/// partials path takes 8..12.
fn norm_phase_base() -> Option<u64> {
    crate::compiler::telemetry::counters("norm", 13)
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
pub const RANGED_NORM_STACK_BYTES: usize = max_usize(R_FRAME as usize
    + crate::compiler::native_core::RANGED_STACK_BYTES, V_FRAME as usize) + 64;

const fn max_usize(a: usize, b: usize) -> usize { if a > b { a } else { b } }

/// `rms_norm_rows(input, gamma, output, rows, width, epsilon, partials,
/// mirrored)` with the scale and gamma products on the vector units: per
/// group of at most NORM_GROUP rows the core writes each row's ranged
/// inverse as a 256-byte FP32 run ([`crate::compiler::native_core::emit_rms_inverse_runs`]),
/// and the slices compute `y = x · inverse` in FP32 and `bf16(y · gamma)`.
/// Rows outside the PE-local window, at most CORE_NORM_ROWS rows, widths
/// that are not whole 128-element units or exceed 4096, and operands off
/// 256-byte boundaries take the core body.
pub fn emit_rms_norm_ranged(arguments: crate::compiler::native_core::RangedNormArguments)
    -> Result<NativeDeviceTask, String>
{
    use crate::compiler::native_core::{RangedNormArguments, INVERSE_RUN_BYTES};
    let core = crate::compiler::native_core::emit_rms_norm_ranged(arguments)?;
    let runs = crate::compiler::native_core::emit_rms_inverse_runs(RangedNormArguments { input: 0,
        gamma: 1, output: 2, rows: 3, width: 4, epsilon: RUN_ARG_EPSILON, partials: 5,
        mirrored: 6 })?;
    let mut a = RngdAssembler::new();
    let core_entry = a.label();
    let runs_entry = a.label();
    let returned = a.label();
    let stalled = a.label();
    let next_group = a.label();
    let finished = a.label();
    let partials_entry = a.label();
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
    let partial_mains = a.append_data_aligned(&partial_main_bytes()?, 16)?;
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
    a.orr_reg64(6, 1, 2)?;
    a.orr_reg64(6, 6, 3)?;
    a.mov_imm64(7, FRAGMENT - 1)?;
    a.and_reg64(6, 6, 7)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, core_entry)?;
    // Square sums on the vector unit: widths up to V_MAX_WIDTH whose equal
    // ranges hold whole four-column blocks (mirrored) or whole columns
    // (sequential).
    let ranged_runs = a.label();
    a.mov_imm64(6, V_MAX_WIDTH)?;
    a.cmp_reg64(5, 6)?;
    a.b_cond(Condition::Hi, ranged_runs)?;
    a.load(Width::Dword, 6, 19, arguments.partials * 8)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Eq, ranged_runs)?;
    a.udiv_reg64(7, 5, 6)?;
    a.mul_reg64(8, 7, 6)?;
    a.cmp_reg64(8, 5)?;
    a.b_cond(Condition::Ne, ranged_runs)?;
    a.load(Width::Dword, 8, 19, arguments.mirrored * 8)?;
    a.cmp_imm64(8, 0)?;
    a.b_cond(Condition::Eq, partials_entry)?;
    a.mov_imm64(8, 3)?;
    a.and_reg64(8, 7, 8)?;
    a.cmp_imm64(8, 0)?;
    a.b_cond(Condition::Eq, partials_entry)?;
    a.bind(ranged_runs)?;
    a.mov_imm64(6, LOCAL_WINDOW)?;
    a.cmp_reg64(1, 6)?;
    a.b_cond(Condition::Cs, core_entry)?;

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
    a.bind(partials_entry)?;
    partials_path(&mut a, arguments, partial_mains, page_table)?;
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

// Vector-unit square sums: eight rows per even lead slice, its odd partner
// slice zero (the reduce adds slice pairs). A batch of up to V_BATCH rows
// moves into VX; the square-sum Mains commit each row's range
// partials `fp32(sum / width)` (mirrored: four-column blocks folded
// (s0 + s3) + (s1 + s2), added in block order; sequential: the transpose
// engine turns the rows into column entries of eight rows and each lane adds
// its row's squares in column order) and the partials move to the frame;
// the core adds `epsilon / partials` to each partial, folds them in range
// order and writes each row's `1 / sqrt(total)` as a 256-byte run; the
// scale Mains then compute `bf16((x · inverse) · gamma)` over the rows in
// place in the slices.
const VX: u32 = 0x0_0000;
const VT: u32 = 0x0_8000;
const VP: u32 = 0x1_0000;
const VXW: u32 = 0x1_8000;
const VI: u32 = 0x2_0000;
const VY: u32 = 0x2_8000;
const VG: u32 = 0x3_0000;
const VGW: u32 = 0x3_8000;
const VZ: u32 = 0x4_0000;
/// Rows of one slice and of one batch; widest row (each region holds eight
/// FP32 rows in 32 KiB).
const V_SLICE_ROWS: u64 = 8;
const V_BATCH: u64 = 128;
const V_MAX_WIDTH: u64 = 1024;
// Frame words after the saved X19..X30.
const V_IN: u32 = 96;
const V_GAMMA: u32 = 104;
const V_OUT: u32 = 112;
const V_LEFT: u32 = 120;
const V_WIDTH: u32 = 128;
const V_ROWB: u32 = 136;
const V_PARTS: u32 = 144;
const V_MIRROR: u32 = 152;
const V_EPS: u32 = 160;
const V_REGION: u32 = 168;
const V_ROWS: u32 = 176;
const V_PBYTES: u32 = 184;
const V_ROW_STRIDE: u32 = 192;
const V_PART_STRIDE: u32 = 200;
/// CNTVCT of the last phase mark ([`norm_phase_base`]).
const V_TICKS: u32 = 208;
/// The lead PE window and the spread scale pass's rows per PE.
const V_WINDOW: u32 = 216;
const V_SHARE: u32 = 224;
/// The square-sum batch's queue tail while the scale descriptors take shape.
const V_TAIL: u32 = 232;
/// Per-PE DMA_W slot words of the spread scale pass, 32 bytes each.
const V_SL_X: u32 = 272;
const V_SL_R: u32 = 304;
const V_SL_G: u32 = 336;
const V_SL_O: u32 = 368;
// Region: eight descriptors, seven Main images, a zero block, the partials
// of a batch (16 slices of at most 1 KiB) and its inverse runs.
const VR_DESC: u64 = 0;
const V_MAINS: usize = 7;
const VR_MAINS: u64 = 2048;
const VR_ZERO: u64 = (VR_MAINS + V_MAINS as u64 * MAIN_STEP).next_multiple_of(256);
const VR_PARTIALS: u64 = VR_ZERO + 256;
const VR_RUNS: u64 = VR_PARTIALS + V_BATCH / V_SLICE_ROWS * 1024;
/// The spread scale pass's descriptors: x rows, inverse runs, gamma and
/// results, one per fused PE each.
const VR_SPREAD: u64 = VR_RUNS + V_BATCH * 256;
const VR_BYTES: u32 = (VR_SPREAD + 4 * MAX_PES as u64 * 256) as u32;
/// Scalar words of the partials path below its region.
const V_LOCALS: u32 = 512;
const V_FRAME: u32 = V_LOCALS + 256 + VR_BYTES;

/// The partial path's Main images, MAIN_STEP apart: mirrored square sums,
/// transpose, sequential square sums, widen x, x · inverse, widen gamma,
/// · gamma. Counts, widths and divisors take their values at run time.
fn partial_main_bytes() -> Result<Vec<u8>, String> {
    let common = |main: &mut MainSfrImage| -> Result<(), String> {
        for offset in 0x10..0x18 { main.set_u8(offset, 0xff)?; }
        for offset in 0x140..0x160 { main.set_u8(offset, 0xff)?; }
        for axis in 0..8 {
            main.set_u16(0x20 + 2 * axis, 1)?;
            main.set_u16(0x110 + 2 * axis, 1)?;
            main.set_u16(0x3c0 + 2 * axis, 1)?;
        }
        main.set_u8(0x59, 8)?;
        main.set_u8(0x5c, 1)
    };
    // BF16 -> FP32 fetch of 16-byte accesses, IO <- VAU, Mul0 square, FPU
    // divide by the width, Clip passed through, FP32 commit.
    let square = |main: &mut MainSfrImage| -> Result<(), String> {
        common(main)?;
        main.set_u32(0x0c, 0x0008_0080)?;
        main.set_u8(0x1c, 16)?;
        main.set_i32(0x30, 16)?;
        main.set_u16(0x54, 4)?;
        main.set_u8(0x80, 10)?;
        main.set_u16(0x160, 0x1543)?;
        main.set_u32(0x1c8, 0x0001_0005)?;
        main.set_u32(0x1e8, 0x0001_0002)?;
        main.set_u32(0x1ec, 0x00f0_0000)?;
        main.set_u32(0x250, 0x0060_0000)?;
        main.set_u32(0x2d0, 0x0005_0000)?;
        main.set_u32(0x338, 0x0040_6000)?;
        main.set_u32(0x380, 0xf000_0111)?;
        main.set_u32(0x3d8, 0xf000_0101)?;
        // Groups of two slices: each even slice's partials, added to its
        // zero odd partner's.
        main.set_u8(0x165, 1)?;
        main.set_u32(0x3f8, 0x4000)
    };
    let mut mirrored = MainSfrImage::zeroed();
    square(&mut mirrored)?;
    mirrored.set_u32(0x18, VX)?;
    mirrored.set_u32(0x108, VP)?;
    mirrored.set_u8(0x10c, 8)?;
    mirrored.set_u8(0x10d, 8)?;
    mirrored.set_i32(0x120, 8)?;
    // Reduce: each 4-lane unit folded, the units of a range added in order.
    mirrored.set_u32(0x3b0, 0x0033_0125)?;
    mirrored.set_u8(0x3d1, 1)?;
    mirrored.set_u8(0x3f2, 1)?;
    let mut transpose = MainSfrImage::zeroed();
    common(&mut transpose)?;
    transpose.set_u32(0x0c, 0x80)?;
    transpose.set_u32(0x18, VX)?;
    transpose.set_u8(0x1c, 16)?;
    // [16-byte access, 2 per block row, 4 rows, column blocks, 2 row groups].
    for (axis, limit) in [(1, 2), (2, 4), (4, 2)] { transpose.set_u16(0x20 + 2 * axis, limit)?; }
    for (axis, stride) in [(0, 16), (1, 16), (3, 32)] { transpose.set_i32(0x30 + 4 * axis, stride)?; }
    transpose.set_u16(0x54, 2)?;
    transpose.set_u8(0x80, 12)?;
    // Transpose engine: blocks of 4 rows x 16 BF16 columns into 16 entries of 4.
    for (offset, value) in [(0xf8, 0x10), (0xf9, 0x04), (0xfa, 0x10), (0xfb, 0x02)] {
        transpose.set_u8(offset, value)?;
    }
    transpose.set_u32(0x108, VT)?;
    transpose.set_u8(0x10c, 8)?;
    transpose.set_u8(0x10d, 8)?;
    // Entry (column c, row group g) at 16c + 8g.
    transpose.set_u16(0x110, 16)?;
    transpose.set_u16(0x114, 2)?;
    for (axis, stride) in [(0, 16), (1, 256), (2, 8)] { transpose.set_i32(0x120 + 4 * axis, stride)?; }
    transpose.set_u16(0x160, 0x1005)?;
    transpose.set_u8(0x164, 0xff)?;
    transpose.set_u32(0x1c8, 0x0005_0000)?;
    transpose.set_u32(0x250, 0x0060_0000)?;
    transpose.set_u32(0x2d0, 0x0005_0000)?;
    transpose.set_u32(0x338, 0x0020_0060)?;
    transpose.set_u32(0x360, 0xf000_0102)?;
    transpose.set_u32(0x3d8, 0xf000_0121)?;
    transpose.set_u32(0x3e0, 0x3f80_0000)?;
    transpose.set_u8(0x3f2, 1)?;
    transpose.set_u8(0x3f3, 1)?;
    transpose.set_u32(0x3f8, 0x4000)?;
    let mut sequential = MainSfrImage::zeroed();
    square(&mut sequential)?;
    sequential.set_u32(0x18, VT)?;
    sequential.set_u32(0x108, VP)?;
    sequential.set_u8(0x10c, 32)?;
    sequential.set_u8(0x10d, 32)?;
    sequential.set_i32(0x120, 32)?;
    // Reduce: per lane, the entries of a range added in column order;
    // accumulators [2 units, range entries, ranges] at strides [1, 0, 2].
    sequential.set_u32(0x3b0, 0x0033_0105)?;
    sequential.set_u16(0x3c0, 2)?;
    sequential.set_u8(0x3d0, 1)?;
    sequential.set_u8(0x3d2, 2)?;
    sequential.set_u8(0x3f2, 1)?;
    sequential.set_u8(0x3f3, 1)?;
    let mut bytes = Vec::new();
    for main in [mirrored, transpose, sequential, widen_main(VX, VXW)?,
        pair_main_f32(Pair::Mul, VXW, VI, VY)?, widen_main(VG, VGW)?,
        pair_main(Pair::Mul, true, VY, VGW, VZ)?] {
        bytes.extend_from_slice(main.bytes());
        bytes.resize(bytes.len().next_multiple_of(MAIN_STEP as usize), 0);
    }
    Ok(bytes)
}

/// The descriptor at X{at}: X{src} → X{dst} in fragments of X{fragment}
/// bytes over `axes` `(count, source stride, destination stride)` of
/// registers (axis 1 on). Then clean it. Uses X7..X10.
fn axes_list_descriptor(a: &mut RngdAssembler, at: u8, src: u8, dst: u8, fragment: u8,
    axes: &[(u8, u8, u8)]) -> Result<(), String>
{
    for offset in (0..256).step_by(8) {
        a.store(Width::Dword, 31, at, offset)?;
    }
    a.store(Width::Dword, src, at, 0x10)?;
    a.store(Width::Dword, dst, at, 0x18)?;
    a.mov_imm64(7, 1)?;
    for (limits, strides, side) in [(0x20_u32, 0x30_u32, 1_usize), (0x50, 0x60, 2)] {
        for axis in 0..8_usize {
            let register = if axis >= 1 && axis <= axes.len() { axes[axis - 1].0 } else { 7 };
            a.store(Width::Half, register, at, limits + 2 * axis as u32)?;
        }
        a.store(Width::Word, fragment, at, strides)?;
        for (index, axis) in axes.iter().enumerate() {
            let register = if side == 1 { axis.1 } else { axis.2 };
            a.store(Width::Word, register, at, strides + 4 + 4 * index as u32)?;
        }
    }
    a.mov_imm64(7, 256)?;
    lines(a, DC_CVAC, at, 7)
}

/// [`norm_phase`] of the partials path, phases 8.. at the same base: 8
/// setup, 9 rows and square sums, 10 inverse runs, 11 scale descriptors,
/// 12 scale batch. Uses X10..X13.
fn partial_phase(a: &mut RngdAssembler, index: Option<u64>) -> Result<(), String> {
    let Some(base) = norm_phase_base() else { return Ok(()) };
    a.emit_word(0xd53b_e04d); // mrs x13, cntvct_el0
    let Some(index) = index else { return a.store(Width::Dword, 13, 31, V_TICKS) };
    a.load(Width::Dword, 10, 31, V_TICKS)?;
    a.store(Width::Dword, 13, 31, V_TICKS)?;
    a.sub_reg64(13, 13, 10)?;
    a.mov_imm64(10, base + 16 * (8 + index))?;
    a.emit_word(0xa940_314b); // ldp x11, x12, [x10]
    a.emit_word(0x9100_056b); // add x11, x11, #1
    a.emit_word(0x8b0d_018c); // add x12, x12, x13
    a.emit_word(0xa900_314b); // stp x11, x12, [x10]
    a.dc_civac(10)
}

/// The vector-partials RMSNorm of [`emit_rms_norm_ranged`]: entered with X1
/// input, X2 gamma, X3 output, X4 rows, X5 width; returns to the caller.
fn partials_path(a: &mut RngdAssembler, arguments: crate::compiler::native_core::RangedNormArguments,
    mains: crate::compiler::isa::Label, page_table: crate::compiler::isa::Label) -> Result<(), String>
{
    use crate::compiler::native_core::{dup_lane, INVERSE_RUN_BYTES};
    let (stalled, returned, next_batch, finished) = (a.label(), a.label(), a.label(), a.label());
    a.reserve_stack(V_FRAME)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (register, local) in [(1_u8, V_IN), (2, V_GAMMA), (3, V_OUT), (4, V_LEFT), (5, V_WIDTH)] {
        a.store(Width::Dword, register, 31, local)?;
    }
    partial_phase(a, None)?;
    a.add_reg64(6, 5, 5)?;
    a.store(Width::Dword, 6, 31, V_ROWB)?;
    for (slot, local) in [(arguments.partials, V_PARTS), (arguments.mirrored, V_MIRROR)] {
        a.load(Width::Dword, 6, 19, slot * 8)?;
        a.store(Width::Dword, 6, 31, local)?;
    }
    a.mov_imm64(6, u64::from(arguments.epsilon))?;
    a.add_reg64(6, 19, 6)?;
    a.load(Width::Word, 6, 6, 0)?;
    a.store(Width::Dword, 6, 31, V_EPS)?;
    a.add_imm64(1, 31, (V_LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, V_REGION)?;
    // The lead PE window of the fused PEs.
    a.mov_imm64(3, 0xfffe0)?;
    a.load(Width::Dword, 2, 3, 0)?;
    a.load(Width::Dword, 4, 3, 8)?;
    a.add_imm64(2, 2, 0x80)?;
    a.lsl_imm64(2, 2, 3)?;
    a.mov_imm64(3, 3)?;
    a.and_reg64(4, 4, 3)?;
    a.add_reg64(2, 2, 4)?;
    a.lsl_imm64(2, 2, 29)?;
    a.store(Width::Dword, 2, 31, V_WINDOW)?;
    // The zero block that the odd slices' rows take.
    a.mov_imm64(2, VR_ZERO)?;
    a.add_reg64(2, 1, 2)?;
    for offset in (0..256).step_by(8) { a.store(Width::Dword, 31, 2, offset)?; }
    a.mov_imm64(3, 256)?;
    lines(a, DC_CVAC, 2, 3)?;
    // Main copies at region + VR_MAINS, 32 bytes a step.
    a.adr(1, mains)?;
    a.load(Width::Dword, 2, 31, V_REGION)?;
    a.mov_imm64(3, VR_MAINS)?;
    a.add_reg64(2, 2, 3)?;
    a.mov_imm64(3, V_MAINS as u64 * MAIN_STEP / 32)?;
    let copy = a.label();
    a.bind(copy)?;
    a.emit_word(0xacc1_0420); // ldp q0, q1, [x1], #32
    a.emit_word(0xac81_0440); // stp q0, q1, [x2], #32
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, copy)?;
    // X21 = width W, X22 = ranges G, X24 = span W / G, w27 = FP32 bits of
    // W. Each slice's rows stay its own: the group fields (+0x164/+0x165)
    // hold 0, a group of one slice.
    a.load(Width::Dword, 21, 31, V_WIDTH)?;
    a.load(Width::Dword, 22, 31, V_PARTS)?;
    a.udiv_reg64(24, 21, 22)?;
    a.emit_word(0x9e23_02a0); // ucvtf s0, x21
    a.fmov_w_from_s(27, 0)?;
    let main_at = |a: &mut RngdAssembler, index: u64| -> Result<(), String> {
        a.load(Width::Dword, 23, 31, V_REGION)?;
        a.mov_imm64(1, VR_MAINS + MAIN_STEP * index)?;
        a.add_reg64(23, 23, 1)
    };
    // Mirrored square sums: W accesses (eight rows of W/8), span/4 units per
    // range, 8G accumulators.
    main_at(a, 0)?;
    a.store(Width::Half, 21, 23, 0x20)?;
    a.store(Width::Word, 21, 23, 0x50)?;
    a.lsr_imm64(1, 24, 2)?;
    a.store(Width::Byte, 1, 23, 0x3b3)?;
    a.lsr_imm64(2, 1, 8)?;
    a.store(Width::Byte, 2, 23, 0x3b4)?;
    a.store(Width::Half, 1, 23, 0x3c0)?;
    a.lsl_imm64(2, 22, 3)?;
    a.store(Width::Half, 2, 23, 0x3c2)?;
    a.store(Width::Half, 2, 23, 0x110)?;
    a.store(Width::Word, 27, 23, 0x3e0)?;
    // Transpose: W / 16 column blocks, rows 2W apart, row groups 8W apart.
    main_at(a, 1)?;
    a.lsr_imm64(1, 21, 4)?;
    a.store(Width::Half, 1, 23, 0x26)?;
    a.store(Width::Half, 1, 23, 0x112)?;
    a.store(Width::Word, 21, 23, 0x50)?;
    a.lsl_imm64(2, 21, 1)?;
    a.store(Width::Word, 2, 23, 0x38)?;
    a.lsl_imm64(2, 21, 3)?;
    a.store(Width::Word, 2, 23, 0x40)?;
    // Sequential square sums: W entries, span entries per range, G ranges.
    main_at(a, 2)?;
    a.store(Width::Half, 21, 23, 0x20)?;
    a.store(Width::Word, 21, 23, 0x50)?;
    a.store(Width::Byte, 24, 23, 0x3b3)?;
    a.lsr_imm64(2, 24, 8)?;
    a.store(Width::Byte, 2, 23, 0x3b4)?;
    a.store(Width::Half, 24, 23, 0x3c2)?;
    a.store(Width::Half, 22, 23, 0x3c4)?;
    a.store(Width::Half, 22, 23, 0x110)?;
    a.store(Width::Word, 27, 23, 0x3e0)?;
    // Scale Mains over one row a slice: W/128 units of 128 elements.
    for index in 3..7_u64 {
        main_at(a, index)?;
        a.lsr_imm64(3, 21, 7)?;
        if index % 2 == 1 { widen_patch(a)?; } else { pair_patch(a)?; }
    }
    a.load(Width::Dword, 23, 31, V_REGION)?;
    a.mov_imm64(1, VR_MAINS)?;
    a.add_reg64(23, 23, 1)?;
    clean(a, 23, V_MAINS as u64 * MAIN_STEP)?;
    // Partial layouts: mirrored, one 8-byte commit per (row, range) in row
    // order, G·64 bytes a slice; sequential, word j + 8p of a slice for row
    // j and range p, G·32 bytes a slice.
    let (sequential_layout, laid_out) = (a.label(), a.label());
    a.load(Width::Dword, 1, 31, V_MIRROR)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, sequential_layout)?;
    a.lsl_imm64(1, 22, 6)?;
    a.lsl_imm64(2, 22, 3)?;
    a.mov_imm64(3, 8)?;
    a.b(laid_out)?;
    a.bind(sequential_layout)?;
    a.lsl_imm64(1, 22, 5)?;
    a.mov_imm64(2, 4)?;
    a.mov_imm64(3, 32)?;
    a.bind(laid_out)?;
    a.store(Width::Dword, 1, 31, V_PBYTES)?;
    a.store(Width::Dword, 2, 31, V_ROW_STRIDE)?;
    a.store(Width::Dword, 3, 31, V_PART_STRIDE)?;

    let imm = TucOperand::Immediate;
    let empty = [imm(0); 4];
    let op4 = TucCommand::registers(4, [0; 4], false)?;
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let lead = |register: u8| [TucOperand::Register(register), imm(EMPTY_SLOT),
        imm(EMPTY_SLOT), imm(EMPTY_SLOT)];
    let branch = (TucCommand::registers(2, [0, 1, 0, 0], false)?,
        [imm(BRANCH_COUNT16), imm(0x0000_0008_00ff_1230), imm(0), imm(0)]);
    let prologue = [
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    let exec = |mask: u16| [(TucCommand::execute(false, 0, mask), empty),
        (TucCommand::wait(false, 0, 0), empty)];
    let load_main = |register: u8| (op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]);

    partial_phase(a, Some(0))?;
    a.bind(next_batch)?;
    a.load(Width::Dword, 25, 31, V_LEFT)?;
    a.cmp_imm64(25, 0)?;
    a.b_cond(Condition::Eq, finished)?;
    a.mov_imm64(1, V_BATCH)?;
    a.cmp_reg64(25, 1)?;
    a.csel64(25, 25, 1, Condition::Cc)?;
    a.store(Width::Dword, 25, 31, V_ROWS)?;
    // X26 = rows bytes; X27 full slices, X28 rows of the last slice, X29
    // slices.
    a.load(Width::Dword, 6, 31, V_ROWB)?;
    a.mul_reg64(26, 25, 6)?;
    a.lsr_imm64(27, 25, 3)?;
    a.mov_imm64(1, 7)?;
    a.and_reg64(28, 25, 1)?;
    a.add_imm64(29, 25, 7)?;
    a.lsr_imm64(29, 29, 3)?;
    // Cache lines: the DMA reads local rows and writes the partials.
    a.load(Width::Dword, 1, 31, V_IN)?;
    lines(a, DC_CVAC, 1, 26)?;
    a.load(Width::Dword, 1, 31, V_REGION)?;
    a.mov_imm64(2, VR_PARTIALS)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, V_PBYTES)?;
    a.mul_reg64(2, 2, 29)?;
    lines(a, DC_CIVAC, 1, 2)?;
    // Descriptors X21 rows in (full slices), X22 rows in (last slice), X23
    // partials out, X20 zero rows of the odd slices. Slice pair k is lead
    // slices 2k, 2k + 1.
    a.load(Width::Dword, 1, 31, V_REGION)?;
    for (index, register) in [21_u8, 22, 23].into_iter().enumerate() {
        a.add_imm64(register, 1, (VR_DESC + 256 * index as u64) as u16)?;
    }
    a.add_imm64(20, 1, (VR_DESC + 256 * 7) as u16)?;
    a.mov_imm64(11, FRAGMENT)?;
    a.lsl_imm64(12, 6, 3)?; // eight rows' bytes
    a.lsr_imm64(13, 12, 8)?; // their fragments
    a.mov_imm64(14, 2 * SLICE_STRIDE)?;
    a.load(Width::Dword, 1, 31, V_REGION)?;
    a.mov_imm64(2, VR_ZERO)?;
    a.add_reg64(1, 1, 2)?;
    a.mov_imm64(2, SLICE_WINDOW + SLICE_STRIDE + u64::from(VX))?;
    axes_list_descriptor(a, 20, 1, 2, 11, &[(13, 31, 11), (29, 31, 14)])?;
    a.load(Width::Dword, 1, 31, V_IN)?;
    a.mov_imm64(2, SLICE_WINDOW + u64::from(VX))?;
    axes_list_descriptor(a, 21, 1, 2, 11, &[(13, 11, 11), (27, 12, 14)])?;
    a.mul_reg64(15, 27, 12)?;
    a.add_reg64(1, 1, 15)?;
    a.mul_reg64(15, 27, 14)?;
    a.add_reg64(2, 2, 15)?;
    a.mul_reg64(13, 28, 6)?;
    a.lsr_imm64(13, 13, 8)?;
    a.mov_imm64(15, 1)?;
    axes_list_descriptor(a, 22, 1, 2, 11, &[(13, 11, 11), (15, 31, 31)])?;
    a.mov_imm64(1, SLICE_WINDOW + u64::from(VP))?;
    a.load(Width::Dword, 2, 31, V_REGION)?;
    a.mov_imm64(3, VR_PARTIALS)?;
    a.add_reg64(2, 2, 3)?;
    a.load(Width::Dword, 16, 31, V_PBYTES)?;
    a.mov_imm64(15, 1)?;
    axes_list_descriptor(a, 23, 1, 2, 16, &[(15, 16, 16), (29, 14, 16)])?;
    // Operands: tags 1 and 2 for the rows (no last-slice transfer without
    // its rows), 3 for the partials; X24, X25, X26 the square-sum Mains.
    a.mov_imm64(10, 1 << 40)?;
    a.orr_reg64(21, 21, 10)?;
    a.mov_imm64(10, 2 << 40)?;
    a.orr_reg64(22, 22, 10)?;
    a.mov_imm64(10, EMPTY_SLOT)?;
    a.cmp_imm64(28, 0)?;
    a.csel64(22, 10, 22, Condition::Eq)?;
    a.cmp_imm64(27, 0)?;
    a.csel64(21, 10, 21, Condition::Eq)?;
    a.mov_imm64(10, 3 << 40)?;
    a.orr_reg64(23, 23, 10)?;
    a.mov_imm64(10, 4 << 40)?;
    a.orr_reg64(20, 20, 10)?;
    a.adr(4, page_table)?;
    a.mov_imm64(10, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 4, 10)?;
    a.load(Width::Dword, 1, 31, V_REGION)?;
    a.mov_imm64(10, 0xff_1000_a500_0000)?;
    for (index, register) in [24_u8, 25, 26].into_iter().enumerate() {
        a.mov_imm64(2, VR_MAINS + MAIN_STEP * index as u64)?;
        a.add_reg64(register, 1, 2)?;
        a.orr_reg64(register, register, 10)?;
    }
    let rows_in = [(dma, lead(21)), (dma, lead(22)), (dma, lead(20)),
        (TucCommand::wait(false, 1, 1), empty), (TucCommand::wait(false, 1, 2), empty),
        (TucCommand::wait(false, 1, 4), empty)];
    let partials_out = [(dma, lead(23)), (TucCommand::wait(false, 1, 3), empty)];
    let mut mirrored_batch = prologue.to_vec();
    mirrored_batch.extend(rows_in);
    mirrored_batch.push(load_main(24));
    mirrored_batch.extend(exec(0x2b));
    mirrored_batch.extend(partials_out);
    let mut sequential_batch = prologue.to_vec();
    sequential_batch.extend(rows_in);
    sequential_batch.push(load_main(25));
    sequential_batch.extend(exec(0x33));
    sequential_batch.push(load_main(26));
    sequential_batch.extend(exec(0x2b));
    sequential_batch.extend(partials_out);
    let (sequential_sums, summed) = (a.label(), a.label());
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.load(Width::Dword, 1, 31, V_MIRROR)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, sequential_sums)?;
    a.submit_tuc_batch_with_timeout(&mirrored_batch, 11, [12, 13, 14, 15], Some(stalled))?;
    a.b(summed)?;
    a.bind(sequential_sums)?;
    a.submit_tuc_batch_with_timeout(&sequential_batch, 11, [12, 13, 14, 15], Some(stalled))?;
    a.bind(summed)?;
    // The scale pass's descriptors take shape while the square sums run;
    // the queue tail waits in the frame.
    a.store(Width::Dword, 11, 31, V_TAIL)?;
    // Spread scale pass: PE p takes rows p·Q .. min(rows, (p + 1)·Q),
    // Q = ceil(rows / PEs), one row per slice: the x rows, each row's
    // inverse run W/64 times, gamma and the results. A PE without rows
    // keeps empty slots.
    a.load(Width::Dword, 25, 31, V_ROWS)?;
    a.add_imm64(1, 25, (MAX_PES - 1) as u16)?;
    a.lsr_imm64(1, 1, MAX_PES.trailing_zeros() as u8)?;
    a.store(Width::Dword, 1, 31, V_SHARE)?;
    for pe in 0..MAX_PES {
        let (empty, filled) = (a.label(), a.label());
        // X13 = the PE's first row, X11 = its rows.
        a.load(Width::Dword, 12, 31, V_SHARE)?;
        a.mov_imm64(13, pe as u64)?;
        a.mul_reg64(13, 12, 13)?;
        a.load(Width::Dword, 25, 31, V_ROWS)?;
        a.cmp_reg64(25, 13)?;
        a.b_cond(Condition::Ls, empty)?;
        a.sub_reg64(11, 25, 13)?;
        a.cmp_reg64(11, 12)?;
        a.csel64(11, 11, 12, Condition::Cc)?;
        a.load(Width::Dword, 6, 31, V_ROWB)?;
        a.lsr_imm64(14, 6, 8)?;
        a.mov_imm64(15, FRAGMENT)?;
        a.mov_imm64(16, SLICE_STRIDE)?;
        a.load(Width::Dword, 5, 31, V_WIDTH)?;
        a.lsr_imm64(17, 5, 6)?;
        let at = |a: &mut RngdAssembler, register: u8, kind: u64| -> Result<(), String> {
            a.load(Width::Dword, register, 31, V_REGION)?;
            a.mov_imm64(10, VR_SPREAD + 256 * (MAX_PES as u64 * kind + pe as u64))?;
            a.add_reg64(register, register, 10)
        };
        // x rows: row bytes of fragments, one row a slice.
        at(a, 21, 0)?;
        a.mul_reg64(1, 13, 6)?;
        a.load(Width::Dword, 2, 31, V_IN)?;
        a.add_reg64(1, 1, 2)?;
        spread_global(a, 1, pe)?;
        a.mov_imm64(2, SLICE_WINDOW + u64::from(VX))?;
        axes_list_descriptor(a, 21, 1, 2, 15, &[(14, 15, 15), (11, 6, 16)])?;
        // Inverse runs: each row's run W/64 times (source stride 0).
        at(a, 22, 1)?;
        a.lsl_imm64(1, 13, INVERSE_RUN_BYTES.trailing_zeros() as u8)?;
        a.load(Width::Dword, 2, 31, V_REGION)?;
        a.add_reg64(1, 1, 2)?;
        a.mov_imm64(2, VR_RUNS)?;
        a.add_reg64(1, 1, 2)?;
        spread_global(a, 1, pe)?;
        a.mov_imm64(2, SLICE_WINDOW + u64::from(VI))?;
        axes_list_descriptor(a, 22, 1, 2, 15, &[(17, 31, 15), (11, 15, 16)])?;
        // Gamma: the row in every slice.
        at(a, 23, 2)?;
        a.load(Width::Dword, 1, 31, V_GAMMA)?;
        spread_global(a, 1, pe)?;
        a.mov_imm64(2, SLICE_WINDOW + u64::from(VG))?;
        axes_list_descriptor(a, 23, 1, 2, 15, &[(14, 15, 15), (11, 31, 16)])?;
        // Results: one row a slice into the output rows.
        at(a, 24, 3)?;
        a.mov_imm64(1, SLICE_WINDOW + u64::from(VZ))?;
        a.mul_reg64(2, 13, 6)?;
        a.load(Width::Dword, 3, 31, V_OUT)?;
        a.add_reg64(2, 2, 3)?;
        spread_global(a, 2, pe)?;
        axes_list_descriptor(a, 24, 1, 2, 15, &[(14, 15, 15), (11, 16, 6)])?;
        for (register, slots, tag) in [(21_u8, V_SL_X, 1_u64), (22, V_SL_R, 2), (23, V_SL_G, 3),
            (24, V_SL_O, 4)] {
            spread_global(a, register, pe)?;
            a.mov_imm64(10, tag << 40)?;
            a.orr_reg64(register, register, 10)?;
            a.store(Width::Dword, register, 31, slots + 8 * pe as u32)?;
        }
        a.b(filled)?;
        a.bind(empty)?;
        a.mov_imm64(1, EMPTY_SLOT)?;
        for slots in [V_SL_X, V_SL_R, V_SL_G, V_SL_O] {
            a.store(Width::Dword, 1, 31, slots + 8 * pe as u32)?;
        }
        a.bind(filled)?;
    }
    a.load(Width::Dword, 11, 31, V_TAIL)?;
    a.drain_tuc_queue_with_timeout(11, 12, 13, 14, Some(stalled))?;
    partial_phase(a, Some(1))?;
    // Inverse runs: per row, total = Σ_p fp32(partial_p + epsilon / G) in
    // range order and the run of 1 / sqrt(total).
    a.load(Width::Dword, 1, 31, V_REGION)?;
    a.mov_imm64(2, VR_PARTIALS)?;
    a.add_reg64(1, 1, 2)?;
    a.load(Width::Dword, 2, 31, V_PBYTES)?;
    a.load(Width::Dword, 25, 31, V_ROWS)?;
    a.add_imm64(29, 25, 7)?;
    a.lsr_imm64(29, 29, 3)?;
    a.mul_reg64(2, 2, 29)?;
    lines(a, DC_IVAC, 1, 2)?;
    a.load(Width::Word, 1, 31, V_EPS)?;
    a.fmov_s_from_w(19, 1)?;
    a.load(Width::Dword, 1, 31, V_PARTS)?;
    a.emit_word(0x9e23_0032); // ucvtf s18, x1
    a.fdiv_s(19, 19, 18)?;
    a.mov_imm64(1, 0x3f80_0000)?;
    a.fmov_s_from_w(21, 1)?;
    // X21 partials, X24 runs, X25 rows, X26 ranges, X27 range stride, X28
    // row stride, X29 slice bytes, X6 row index.
    a.load(Width::Dword, 21, 31, V_REGION)?;
    a.mov_imm64(1, VR_RUNS)?;
    a.add_reg64(24, 21, 1)?;
    a.mov_imm64(1, VR_PARTIALS)?;
    a.add_reg64(21, 21, 1)?;
    a.load(Width::Dword, 26, 31, V_PARTS)?;
    a.load(Width::Dword, 27, 31, V_PART_STRIDE)?;
    a.load(Width::Dword, 28, 31, V_ROW_STRIDE)?;
    a.load(Width::Dword, 29, 31, V_PBYTES)?;
    a.mov_imm64(6, 0)?;
    // Four rows a step while four remain (rows 4k..4k+3 share a slice):
    // lane k folds row r + k in range order; vector FSQRT and FDIV give each
    // lane's 1 / sqrt(total). v19 = splat(epsilon / G), v21 = splat(1.0).
    dup_lane(a, 19, 19, 0);
    dup_lane(a, 21, 21, 0);
    let (quad, quads_done, mirrored_ranges, sequential_ranges, folded) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    a.bind(quad)?;
    a.add_imm64(1, 6, 4)?;
    a.cmp_reg64(1, 25)?;
    a.b_cond(Condition::Hi, quads_done)?;
    a.lsr_imm64(1, 6, 3)?;
    a.mul_reg64(1, 1, 29)?;
    a.mov_imm64(2, 7)?;
    a.and_reg64(2, 6, 2)?;
    a.mul_reg64(2, 2, 28)?;
    a.add_reg64(7, 21, 1)?;
    a.add_reg64(7, 7, 2)?;
    a.emit_word(0x6f00_e408); // movi v8.2d, #0
    a.mov_reg64(5, 26)?;
    a.load(Width::Dword, 1, 31, V_MIRROR)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, sequential_ranges)?;
    // Mirrored: row k's partials 8 bytes apart at X7 + k·row stride.
    a.mov_reg64(1, 7)?;
    a.add_reg64(2, 1, 28)?;
    a.add_reg64(3, 2, 28)?;
    a.add_reg64(4, 3, 28)?;
    a.bind(mirrored_ranges)?;
    for (lane, register) in [(0_u32, 1_u32), (1, 2), (2, 3), (3, 4)] {
        let (q, s) = (lane >> 1, lane & 1);
        // ld1 {v9.s}[lane], [xR], x27
        a.emit_word(0x0dc0_8000 | (q << 30) | (27 << 16) | (s << 12) | (register << 5) | 9);
    }
    a.emit_word(0x4e33_d529); // fadd v9.4s, v9.4s, v19.4s
    a.emit_word(0x4e29_d508); // fadd v8.4s, v8.4s, v9.4s
    a.sub_imm64(5, 5, 1)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, mirrored_ranges)?;
    a.b(folded)?;
    // Sequential: the four rows' partial p as one 16-byte run, runs 32
    // bytes apart.
    a.bind(sequential_ranges)?;
    a.emit_word(0x3cc2_04e9); // ldr q9, [x7], #32
    a.emit_word(0x4e33_d529); // fadd v9.4s, v9.4s, v19.4s
    a.emit_word(0x4e29_d508); // fadd v8.4s, v8.4s, v9.4s
    a.sub_imm64(5, 5, 1)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, sequential_ranges)?;
    a.bind(folded)?;
    a.emit_word(0x6ea1_f908); // fsqrt v8.4s, v8.4s
    a.emit_word(0x6e28_fea0); // fdiv v0.4s, v21.4s, v8.4s
    for lane in 0..4_u8 {
        dup_lane(a, 7, 0, lane);
        for step in 0..(INVERSE_RUN_BYTES / 16) as u32 {
            a.emit_word(0x3d80_0000 | (step << 10) | (24 << 5) | 7); // str q7, [x24, #16·step]
        }
        a.add_imm64(24, 24, INVERSE_RUN_BYTES as u16)?;
    }
    a.add_imm64(6, 6, 4)?;
    a.b(quad)?;
    a.bind(quads_done)?;
    let (row, row_done, range) = (a.label(), a.label(), a.label());
    a.bind(row)?;
    a.cmp_reg64(6, 25)?;
    a.b_cond(Condition::Cs, row_done)?;
    // X7 = partials + (r / 8)·slice bytes + (r mod 8)·row stride.
    a.lsr_imm64(1, 6, 3)?;
    a.mul_reg64(1, 1, 29)?;
    a.mov_imm64(2, 7)?;
    a.and_reg64(2, 6, 2)?;
    a.mul_reg64(2, 2, 28)?;
    a.add_reg64(7, 21, 1)?;
    a.add_reg64(7, 7, 2)?;
    a.mov_imm64(1, 0)?;
    a.fmov_s_from_w(8, 1)?;
    a.mov_reg64(5, 26)?;
    a.bind(range)?;
    a.load(Width::Word, 1, 7, 0)?;
    a.fmov_s_from_w(9, 1)?;
    a.fadd_s(9, 9, 19)?;
    a.fadd_s(8, 8, 9)?;
    a.add_reg64(7, 7, 27)?;
    a.sub_imm64(5, 5, 1)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, range)?;
    a.fsqrt_s(8, 8)?;
    a.fdiv_s(0, 21, 8)?;
    dup_lane(a, 7, 0, 0);
    for step in 0..(INVERSE_RUN_BYTES / 16) as u32 {
        a.emit_word(0x3d80_0000 | (step << 10) | (24 << 5) | 7); // str q7, [x24, #16·step]
    }
    a.add_imm64(24, 24, INVERSE_RUN_BYTES as u16)?;
    a.add_imm64(6, 6, 1)?;
    a.b(row)?;
    a.bind(row_done)?;
    partial_phase(a, Some(2))?;
    // The DMA reads the runs and, when local, gamma; it writes local outputs.
    a.load(Width::Dword, 1, 31, V_REGION)?;
    a.mov_imm64(2, VR_RUNS)?;
    a.add_reg64(1, 1, 2)?;
    a.lsl_imm64(2, 25, 8)?;
    lines(a, DC_CVAC, 1, 2)?;
    a.load(Width::Dword, 1, 31, V_GAMMA)?;
    a.load(Width::Dword, 2, 31, V_ROWB)?;
    lines(a, DC_CVAC, 1, 2)?;
    a.load(Width::Dword, 6, 31, V_ROWB)?;
    a.mul_reg64(26, 25, 6)?;
    a.load(Width::Dword, 1, 31, V_OUT)?;
    lines(a, DC_CIVAC, 1, 26)?;
    a.adr(4, page_table)?;
    a.mov_imm64(10, 0xff_0200_1000_0000)?;
    a.orr_reg64(4, 4, 10)?;
    a.load(Width::Dword, 1, 31, V_REGION)?;
    a.mov_imm64(10, 0xff_1000_a500_0000)?;
    for (index, register) in [9_u8, 26, 28, 29].into_iter().enumerate() {
        a.mov_imm64(2, VR_MAINS + MAIN_STEP * (3 + index as u64))?;
        a.add_reg64(register, 1, 2)?;
        a.orr_reg64(register, register, 10)?;
    }
    partial_phase(a, Some(3))?;
    let spread = |slots: u32| -> [TucOperand; 4] {
        std::array::from_fn(|pe| TucOperand::Stack(slots + 8 * pe as u32))
    };
    let mut scale_batch = prologue.to_vec();
    scale_batch.extend([(dma, spread(V_SL_X)), (dma, spread(V_SL_R)), (dma, spread(V_SL_G)),
        (TucCommand::wait(false, 1, 1), empty), (TucCommand::wait(false, 1, 2), empty),
        (TucCommand::wait(false, 1, 3), empty)]);
    for (index, register) in [9_u8, 26, 28, 29].into_iter().enumerate() {
        scale_batch.push(load_main(register));
        if index % 2 == 1 { scale_batch.push(branch); }
        scale_batch.extend(exec(0x2b));
    }
    scale_batch.extend([(dma, spread(V_SL_O)), (TucCommand::wait(false, 1, 4), empty)]);
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(stalled))?;
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&scale_batch, 11, [12, 13, 14, 15], Some(stalled))?;
    partial_phase(a, Some(4))?;
    // Local outputs leave the cache; the next batch's rows follow.
    a.load(Width::Dword, 25, 31, V_ROWS)?;
    a.load(Width::Dword, 6, 31, V_ROWB)?;
    a.mul_reg64(26, 25, 6)?;
    a.load(Width::Dword, 1, 31, V_OUT)?;
    lines(a, DC_IVAC, 1, 26)?;
    for local in [V_IN, V_OUT] {
        a.load(Width::Dword, 1, 31, local)?;
        a.add_reg64(1, 1, 26)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.load(Width::Dword, 1, 31, V_LEFT)?;
    a.sub_reg64(1, 1, 25)?;
    a.store(Width::Dword, 1, 31, V_LEFT)?;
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
    a.release_stack(V_FRAME)?;
    a.ret(30)
}

/// Rebase a lead SCM address in X{register} into the lead PE window for
/// fused PE `pe` (frame word V_WINDOW); other addresses keep their value.
/// Uses X10.
fn spread_global(a: &mut RngdAssembler, register: u8, pe: usize) -> Result<(), String> {
    if pe == 0 { return Ok(()); }
    let far = a.label();
    a.mov_imm64(10, LOCAL_WINDOW)?;
    a.cmp_reg64(register, 10)?;
    a.b_cond(Condition::Cs, far)?;
    a.load(Width::Dword, 10, 31, V_WINDOW)?;
    a.add_reg64(register, register, 10)?;
    a.bind(far)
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
pub fn emit_rms_norm(arguments: crate::compiler::native_core::NormArguments)
    -> Result<NativeDeviceTask, String>
{
    use crate::compiler::native_core::{dup_lane, three};
    let core = crate::compiler::native_core::emit_rms_norm_rows(arguments)?;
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
    crate::compiler::native_core::lane_square_sums(&mut a, &pointers[..4], 22, 22)?;
    crate::compiler::native_core::lane_square_sums(&mut a, &pointers[4..], 22, 23)?;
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
/// Rows of one PE in a batch: one slice each.
const PAIR_ROWS: u64 = 64;
/// Fused PEs of a batch; each takes a run of the batch's rows on its own
/// slices.
const PAIR_PES: u64 = 4;
/// Rows of one batch over every PE.
const PAIR_BATCH: u64 = 128;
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
/// The lead PE window and the batch rows of each PE.
const Q_WINDOW: u32 = 184;
const Q_PE_ROWS: u32 = 192;
/// Slot tables of the six transfers (X, Xs right halves, Xs left halves,
/// K1, K2, out), one 8-byte slot per PE.
const Q_SLOTS: u32 = 200;
const Q_LOCALS: u32 = (Q_SLOTS + 6 * 8 * PAIR_PES as u32).next_multiple_of(16);
// Region: six descriptors per PE, three Main images, the K1 and K2 staging rows.
const QR_DESCRIPTORS: u64 = 0;
const QR_MAINS: u64 = 6 * 256 * PAIR_PES;
const QR_K1: u64 = QR_MAINS + 3 * MAIN_STEP + 256 - (QR_MAINS + 3 * MAIN_STEP) % 256;
const PAIR_KB: u64 = 256;
const QR_K2: u64 = QR_K1 + PAIR_BATCH * PAIR_KB;
const QR_BYTES: u32 = (QR_K2 + PAIR_BATCH * PAIR_KB) as u32;
const Q_FRAME: u32 = Q_LOCALS + 256 + QR_BYTES;
/// Native stack of the pair-rotation body and its core fallback.
pub const PAIR_STACK_BYTES: usize = Q_FRAME as usize + 160;

/// DMA tag of transfer `transfer` (0..6) on every PE. A wait follows the
/// lead PE's run, the longest of the batch, as in the other multi-PE
/// bodies.
fn pair_tag(transfer: usize) -> u64 { 1 + transfer as u64 }

const _: () = assert!(PAIR_BATCH <= PAIR_PES * PAIR_ROWS);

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
pub fn emit_pair_rows(arguments: crate::compiler::native_core::PairArguments, rows: u32)
    -> Result<NativeDeviceTask, String>
{
    let core = crate::compiler::native_core::emit_pairwise_rows(arguments, Some(rows))?;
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
    a.add_imm64(1, 31, (Q_LOCALS + 255) as u16)?;
    a.align_down_256(1, 1)?;
    a.store(Width::Dword, 1, 31, Q_REGION)?;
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
    a.store(Width::Dword, 2, 31, Q_WINDOW)?;
    // Main copies at region + QR_MAINS, patched for the row's units.
    a.adr(1, main_data)?;
    a.load(Width::Dword, 2, 31, Q_REGION)?;
    a.mov_imm64(3, QR_MAINS)?;
    a.add_reg64(2, 2, 3)?;
    a.mov_imm64(3, main_bytes.len() as u64 / 8)?;
    // X4..X8 stand in the frame words; the patches below reload them.
    crate::compiler::native_core::copy_words(&mut a, 1, 2, 3, 8, [4, 5, 6, 7])?;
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
    a.mov_imm64(1, PAIR_BATCH)?;
    a.cmp_reg64(25, 1)?;
    a.csel64(25, 25, 1, Condition::Cc)?;
    a.store(Width::Dword, 25, 31, Q_BATCH)?;
    // Rows per PE: the batch's rows split over min(PAIR_PES, ceil(rows / 8))
    // PEs in runs of ceil(rows / PEs), the lead's run the longest.
    a.add_imm64(1, 25, 7)?;
    a.lsr_imm64(1, 1, 3)?;
    a.mov_imm64(2, PAIR_PES)?;
    a.cmp_reg64(1, 2)?;
    a.csel64(1, 1, 2, Condition::Cc)?;
    a.add_reg64(2, 25, 1)?;
    a.sub_imm64(2, 2, 1)?;
    a.udiv_reg64(2, 2, 1)?;
    a.store(Width::Dword, 2, 31, Q_PE_ROWS)?;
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
    for staging in [QR_K1, QR_K2] {
        a.load(Width::Dword, 1, 31, Q_REGION)?;
        a.mov_imm64(2, staging)?;
        a.add_reg64(1, 1, 2)?;
        a.lsl_imm64(2, 25, PAIR_KB.trailing_zeros() as u8)?;
        lines(&mut a, DC_CVAC, 1, 2)?;
    }
    // Per PE p, six descriptors at region + 256·(6p + d): X, Xs right
    // halves, Xs left halves, K1, K2, out. PE p takes batch rows from
    // p·Q_PE_ROWS on; a PE without rows gets empty slots.
    for pe in 0..PAIR_PES as usize {
        let (active, published) = (a.label(), a.label());
        // X12 = the PE's rows, X28 = its first row.
        a.load(Width::Dword, 1, 31, Q_PE_ROWS)?;
        a.mov_imm64(2, pe as u64)?;
        a.mul_reg64(28, 1, 2)?;
        a.load(Width::Dword, 25, 31, Q_BATCH)?;
        a.cmp_reg64(28, 25)?;
        a.b_cond(Condition::Cc, active)?;
        a.mov_imm64(1, EMPTY_SLOT)?;
        for transfer in 0..6_u32 {
            a.store(Width::Dword, 1, 31, Q_SLOTS + 32 * transfer + 8 * pe as u32)?;
        }
        a.b(published)?;
        a.bind(active)?;
        a.sub_reg64(12, 25, 28)?;
        a.cmp_reg64(12, 1)?;
        a.csel64(12, 12, 1, Condition::Cc)?;
        // X21..X24, X26, X27: the PE's descriptors.
        a.load(Width::Dword, 1, 31, Q_REGION)?;
        for (index, register) in [21_u8, 22, 23, 24, 26, 27].into_iter().enumerate() {
            a.mov_imm64(2, QR_DESCRIPTORS + 256 * (6 * pe as u64 + index as u64))?;
            a.add_reg64(register, 1, 2)?;
        }
        // X11 units, X13 row bytes, X14 slice stride, X15 256, X16 groups,
        // X17 half bytes, X18 group bytes, X19 coefficient row bytes.
        a.load(Width::Dword, 11, 31, Q_UNITS)?;
        a.load(Width::Dword, 13, 31, Q_ROWB)?;
        a.mov_imm64(14, SLICE_STRIDE)?;
        a.mov_imm64(15, FRAGMENT)?;
        a.load(Width::Dword, 16, 31, Q_GROUPS)?;
        a.load(Width::Dword, 17, 31, Q_PAIRS)?;
        a.lsl_imm64(17, 17, 1)?;
        a.lsl_imm64(18, 17, 1)?;
        a.mov_imm64(19, PAIR_KB)?;
        // X29 = the PE's first input row, X30 = its first output row; rows
        // in the lead's local window reach other PEs through the window.
        a.mul_reg64(29, 28, 13)?;
        a.load(Width::Dword, 1, 31, Q_OUT)?;
        a.add_reg64(30, 1, 29)?;
        a.load(Width::Dword, 1, 31, Q_IN)?;
        a.add_reg64(29, 1, 29)?;
        if pe > 0 {
            for register in [29_u8, 30] {
                let remote = a.label();
                a.mov_imm64(10, LOCAL_WINDOW)?;
                a.cmp_reg64(register, 10)?;
                a.b_cond(Condition::Cs, remote)?;
                a.load(Width::Dword, 10, 31, Q_WINDOW)?;
                a.add_reg64(register, register, 10)?;
                a.bind(remote)?;
            }
        }
        a.mov_reg64(1, 29)?;
        a.mov_imm64(2, SLICE_WINDOW + u64::from(PX))?;
        axes_descriptor(&mut a, 21, 1, 2, 15, [(11, 15, 15), (12, 13, 14)])?;
        a.add_reg64(1, 29, 17)?;
        a.mov_imm64(2, SLICE_WINDOW + u64::from(PXS))?;
        axes_descriptor(&mut a, 22, 1, 2, 17, [(16, 18, 18), (12, 13, 14)])?;
        a.mov_reg64(1, 29)?;
        a.mov_imm64(2, SLICE_WINDOW + u64::from(PXS))?;
        a.add_reg64(2, 2, 17)?;
        axes_descriptor(&mut a, 23, 1, 2, 17, [(16, 18, 18), (12, 13, 14)])?;
        for (register, staging, sram) in [(24_u8, QR_K1, PK1), (26, QR_K2, PK2)] {
            a.load(Width::Dword, 1, 31, Q_REGION)?;
            a.mov_imm64(2, staging)?;
            a.add_reg64(1, 1, 2)?;
            a.mul_reg64(2, 28, 19)?;
            a.add_reg64(1, 1, 2)?;
            if pe > 0 {
                a.load(Width::Dword, 10, 31, Q_WINDOW)?;
                a.add_reg64(1, 1, 10)?;
            }
            a.mov_imm64(2, SLICE_WINDOW + u64::from(sram))?;
            axes_descriptor(&mut a, register, 1, 2, 18, [(16, 31, 18), (12, 19, 14)])?;
        }
        a.mov_imm64(1, SLICE_WINDOW + u64::from(POUT))?;
        axes_descriptor(&mut a, 27, 1, 30, 15, [(11, 15, 15), (12, 14, 13)])?;
        // Slots: the descriptor through the lead window for PE p > 0, and
        // a tag of its own per PE and transfer.
        for (transfer, register) in [21_u8, 22, 23, 24, 26, 27].into_iter().enumerate() {
            if pe > 0 {
                a.load(Width::Dword, 10, 31, Q_WINDOW)?;
                a.add_reg64(register, register, 10)?;
            }
            a.mov_imm64(10, pair_tag(transfer) << 40)?;
            a.orr_reg64(register, register, 10)?;
            a.store(Width::Dword, register, 31, Q_SLOTS + 32 * transfer as u32 + 8 * pe as u32)?;
        }
        a.bind(published)?;
    }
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
    let table = |transfer: u32| -> [TucOperand; 4] {
        std::array::from_fn(|pe| TucOperand::Stack(Q_SLOTS + 32 * transfer + 8 * pe as u32))
    };
    let branch = (TucCommand::registers(2, [0, 1, 0, 0], false)?,
        [imm(BRANCH_COUNT16), imm(0x0000_0008_00ff_1230), imm(0), imm(0)]);
    let exec = [(TucCommand::execute(false, 0, 0x2b), empty), (TucCommand::wait(false, 0, 0), empty)];
    let mut commands = vec![
        (TucCommand::imm_to_sfr(0, 1)?, [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)]),
        (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
        (TucCommand::imm_to_sfr(0, 128)?, [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)]),
    ];
    // The five input runs of every PE go out on tags of their own ahead
    // of the first Main image, and the waits follow, so the transfers and
    // the load overlap.
    for transfer in 0..5_u32 {
        commands.push((dma, table(transfer)));
    }
    let waits = |transfer: usize| -> Vec<(TucCommand, [TucOperand; 4])> {
        vec![(TucCommand::wait(false, 1, pair_tag(transfer) as u16), empty)]
    };
    for (index, &register) in mains.iter().enumerate() {
        commands.push((op4, [TucOperand::Register(register), imm(0), imm(0), imm(0)]));
        commands.push(branch);
        if index == 0 {
            for transfer in 0..5 { commands.extend(waits(transfer)); }
        }
        commands.extend(exec);
    }
    commands.push((dma, table(5)));
    commands.extend(waits(5));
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

// ---------------------------------------------------------------------------
// Lane Mains: one vector-unit pass over dense slice SRAM runs, the Main
// images of the elementwise rows (`lower::rngd::vector`).
// ---------------------------------------------------------------------------

/// The element encoding of one slice SRAM run a lane Main fetches or
/// commits. Every lane computes in 32 bits: the fetch widens narrower
/// elements, the commit narrows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lane {
    F32,
    Bf16,
    F16,
    I32,
    I16,
    I8,
}

impl Lane {
    /// Bytes of one element in SRAM.
    pub const fn bytes(self) -> u32 {
        match self {
            Self::F32 | Self::I32 => 4,
            Self::Bf16 | Self::F16 | Self::I16 => 2,
            Self::I8 => 1,
        }
    }

    /// Fetch flit bytes (eight elements), the fetch type conversion
    /// (`+0x0e`) and the packet word count (`+0x54`).
    const fn fetch(self) -> (u8, u32, u16) {
        match self {
            Self::F32 | Self::I32 => (32, 0, 8),
            Self::Bf16 => (16, 8, 4),
            Self::F16 => (16, 9, 4),
            Self::I16 => (16, 5, 4),
            Self::I8 => (8, 4, 4),
        }
    }

    /// Whether the lane holds integers.
    pub const fn integral(self) -> bool { matches!(self, Self::I32 | Self::I16 | Self::I8) }
}

/// One unit of the vector arithmetic unit, by its operation word's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    And,
    Or,
    Xor,
    Lshift,
    Rshift,
    FxpAdd,
    FxpLshift,
    FxpMul,
    FxpRshift,
    Fma,
    Fpu,
    Exp,
    Mul0,
    Mul1,
    Div,
    ClipAdd,
    ClipMax,
    ClipMin,
}

/// The four routed clusters of the arithmetic unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cluster { Logic, Fxp, Fp, Clip, Divider }

impl Unit {
    /// Main offset of the unit's 64-bit operation word; its scalar words
    /// follow at `+8`, `+12`, `+16`.
    pub const fn offset(self) -> usize {
        match self {
            Self::And => 0x258,
            Self::Or => 0x270,
            Self::Xor => 0x288,
            Self::Lshift => 0x2a0,
            Self::Rshift => 0x2b8,
            Self::FxpAdd => 0x2d8,
            Self::FxpLshift => 0x2f0,
            Self::FxpMul => 0x308,
            Self::FxpRshift => 0x320,
            Self::Fma => 0x340,
            Self::Fpu => 0x360,
            Self::Exp => 0x378,
            Self::Mul0 => 0x380,
            Self::Mul1 => 0x398,
            Self::Div => 0x3d8,
            Self::ClipAdd => 0x400,
            Self::ClipMax => 0x418,
            Self::ClipMin => 0x430,
        }
    }

    /// The register-file module that feeds the unit's operand.
    pub const fn module(self) -> u8 {
        match self {
            Self::And => 1,
            Self::Or => 2,
            Self::Xor => 3,
            Self::Lshift => 4,
            Self::Rshift => 5,
            Self::FxpAdd => 6,
            Self::FxpLshift => 7,
            Self::FxpMul => 8,
            Self::FxpRshift => 9,
            Self::Fma => 10,
            Self::Fpu => 11,
            Self::Exp => 12,
            Self::Mul0 => 13,
            Self::Mul1 => 14,
            Self::Div => 15,
            Self::ClipAdd => 16,
            Self::ClipMax => 17,
            Self::ClipMin => 18,
        }
    }

    /// The unit's cluster and its place in the cluster's route word.
    const fn place(self) -> (Cluster, u32) {
        match self {
            Self::And => (Cluster::Logic, 0),
            Self::Or => (Cluster::Logic, 1),
            Self::Xor => (Cluster::Logic, 2),
            Self::Lshift => (Cluster::Logic, 3),
            Self::Rshift => (Cluster::Logic, 4),
            Self::FxpAdd => (Cluster::Fxp, 0),
            Self::FxpLshift => (Cluster::Fxp, 1),
            Self::FxpMul => (Cluster::Fxp, 2),
            Self::FxpRshift => (Cluster::Fxp, 3),
            Self::Fma => (Cluster::Fp, 0),
            Self::Fpu => (Cluster::Fp, 1),
            Self::Exp => (Cluster::Fp, 2),
            Self::Mul0 => (Cluster::Fp, 3),
            Self::Mul1 => (Cluster::Fp, 4),
            Self::ClipAdd => (Cluster::Clip, 0),
            Self::ClipMax => (Cluster::Clip, 1),
            Self::ClipMin => (Cluster::Clip, 2),
            Self::Div => (Cluster::Divider, 0),
        }
    }

    /// Bytes one register-file access of the unit reads: the FP cluster
    /// takes four FP32 lanes an access, the other clusters a whole flit.
    const fn access(self) -> u16 {
        match self.place().0 { Cluster::Fp | Cluster::Divider => 16, _ => 32 }
    }
}

/// Route word of one cluster: units `chain` in order, the first fed by the
/// cluster input `input`, the cluster output (nibble `out`) by the last.
fn cluster_route(chain: &[u32], input: u32, out: u32) -> u32 {
    let mut word = 0;
    let mut previous = input;
    for &unit in chain {
        word |= previous << (4 * unit);
        previous = unit + 1;
    }
    word | previous << (4 * out)
}

/// Operation word that takes the unit's operand from scalar word 0:
/// operation `op`, operand order `arg` (0 stream ∘ operand, 2 operand ∘
/// stream), the register comparator always true.
pub const fn scalar_mode(op: u64, arg: u64) -> u64 { 0xf000_0100 | arg << 4 | op }

/// Operation word that takes the unit's operand from the register file
/// under the alternating runs' condition (branch ID 8, mask 8).
pub const fn runs_mode(op: u64, arg: u64) -> u64 { 0x0088_0000_0002_0020 & !0xf0 | arg << 4 | op }

/// Operation word that takes the unit's operand from the register file on
/// every access (the ring of the stream's own flits).
pub const fn ring_mode(op: u64, arg: u64) -> u64 { 0x00f0_0000_0001_0000 | arg << 4 | op }

/// One unit's operation in a lane Main.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnitOp {
    pub unit: Unit,
    pub mode: u64,
    pub scalars: [u32; 3],
}

impl UnitOp {
    pub const fn new(unit: Unit, mode: u64, scalar: u32) -> Self { Self { unit, mode, scalars: [scalar, 0, 0] } }
}

/// Where a lane Main's register-file operand comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand {
    /// Scalar words alone.
    None,
    /// The stream's own flits, written to a ring the reader of `reader` reads
    /// back in order.
    Ring { reader: Unit },
    /// Alternating chunks of `chunk` flits: the run at `first` writes the
    /// register file of `reader`, the stream's chunk reads it beside its own
    /// flit; the results of the stream's chunks commit.
    Runs { first: u32, reader: Unit, chunk: u16 },
}

/// One lane Main: `flits` flits of the run at `source` through `ops`, the
/// results committed at `target`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneMain {
    pub source: u32,
    pub lane: Lane,
    pub flits: u32,
    /// The stream is one flit fetched again for every flit: a value
    /// broadcast over the slice's block.
    pub repeat: bool,
    pub operand: Operand,
    pub ops: Vec<UnitOp>,
    /// Branch unit word (`+0x230`) and its scalar (`+0x238`).
    pub branch: Option<(u32, u32)>,
    /// FXP to FP (`+0x3f0`) and FP to FXP (`+0x3f1`) conversions.
    pub convert: (u8, u8),
    pub target: u32,
    pub out: Lane,
}

/// The Main image of `spec`.
pub fn lane_main(spec: &LaneMain) -> Result<MainSfrImage, String> {
    let mut main = MainSfrImage::zeroed();
    common_main(&mut main)?;
    let (width, conversion, words) = spec.lane.fetch();
    main.set_u32(0x0c, 0x80 | conversion << 16)?;
    main.set_u32(0x18, spec.source)?;
    main.set_u8(0x1c, width)?;
    main.set_u16(0x54, words)?;
    let flits = u16::try_from(spec.flits).map_err(|_| String::from("lane Main flit count"))?;
    if spec.repeat && spec.operand != Operand::None { return Err(String::from("lane Main repeat beside an operand")); }
    match spec.operand {
        Operand::Runs { first, reader, chunk } => {
            if chunk == 0 || flits % chunk != 0 { return Err(String::from("lane Main chunk")); }
            // [flit, chunk flits, the two runs, chunks]: the first run's
            // chunk, then the stream's.
            main.set_u32(0x18, first)?;
            main.set_u16(0x22, chunk)?;
            main.set_u16(0x24, 2)?;
            main.set_u16(0x26, flits / chunk)?;
            main.set_i32(0x30, i32::from(width))?;
            main.set_i32(0x34, i32::from(width))?;
            main.set_i32(0x38, spec.source as i32 - first as i32)?;
            main.set_i32(0x3c, i32::from(width) * i32::from(chunk))?;
            main.set_u32(0x50, 2 * spec.flits)?;
            main.set_u16(0x1c0, 0x8821)?;
            main.set_u32(0x230, u32::from(chunk) << 24 | 2)?;
            main.set_u16(0x24e, 0x8002)?;
            main.set_u8(0x44c, reader.module())?;
            main.set_u8(0x44d, reader.module())?;
            let access = reader.access();
            let per = 32 / access;
            for indexer in [0x4e8_usize, 0x508] {
                main.set_u16(indexer, chunk * per)?;
                main.set_u16(indexer + 2, flits / chunk)?;
                main.set_u16(indexer + 16, access)?;
            }
        }
        Operand::Ring { reader } => {
            main.set_u16(0x22, flits)?;
            main.set_i32(0x30, i32::from(width))?;
            main.set_i32(0x34, i32::from(width))?;
            main.set_u32(0x50, spec.flits)?;
            main.set_u16(0x24e, 0xf001)?;
            main.set_u8(0x44c, reader.module())?;
            main.set_u8(0x44d, 0x13)?; // writer 5: SplitLayer
            let accesses = u32::from(32 / reader.access()) * spec.flits;
            for indexer in [0x4e8_usize, 0x508] {
                main.set_u16(indexer, RING as u16)?;
                main.set_u16(indexer + 2, accesses.div_ceil(RING as u32) as u16)?;
                main.set_u16(indexer + 16, reader.access())?;
            }
        }
        Operand::None => {
            main.set_u16(0x22, flits)?;
            main.set_i32(0x30, i32::from(width))?;
            main.set_i32(0x34, if spec.repeat { 0 } else { i32::from(width) })?;
            main.set_u32(0x50, spec.flits)?;
            main.set_u8(0x454, 0)?;
            main.set_u8(0x455, 0)?;
        }
    }
    // Routes: each cluster chains its units in the order `ops` names them.
    let mut chains: [Vec<u32>; 4] = Default::default();
    for op in &spec.ops {
        let (cluster, place) = op.unit.place();
        let at = op.unit.offset();
        main.set_u32(at, op.mode as u32)?;
        main.set_u32(at + 4, (op.mode >> 32) as u32)?;
        if op.unit != Unit::Exp {
            for (index, scalar) in op.scalars.iter().enumerate() { main.set_u32(at + 8 + 4 * index, *scalar)?; }
        }
        match cluster {
            Cluster::Logic => chains[0].push(place),
            Cluster::Fxp => chains[1].push(place),
            Cluster::Fp => chains[2].push(place),
            Cluster::Clip => chains[3].push(place),
            Cluster::Divider => {}
        }
    }
    main.set_u32(0x250, cluster_route(&chains[0], 6, 5))?;
    main.set_u32(0x2d0, cluster_route(&chains[1], 5, 4))?;
    main.set_u32(0x338, cluster_route(&chains[2], 6, 5))?;
    main.set_u32(0x3f8, cluster_route(&chains[3], 4, 3))?;
    if let Some((word, scalar)) = spec.branch {
        if matches!(spec.operand, Operand::Runs { .. }) { return Err(String::from("lane Main branch beside runs")); }
        main.set_u32(0x230, word)?;
        main.set_u32(0x238, scalar)?;
    }
    main.set_u8(0x3f0, spec.convert.0)?;
    main.set_u8(0x3f1, spec.convert.1)?;
    // Commit: one packet a flit at the lane's own width; narrower lanes
    // take the VRU cast (mode | count 1 << 4): Int8 2, Int16 3, BF16 6,
    // FP16 7, each from the lane's 32 bits (integers keep their low bits).
    main.set_u32(0x108, spec.target)?;
    main.set_u16(0x110, flits)?;
    let (cast, width) = match spec.out {
        Lane::F32 | Lane::I32 => (0, 32),
        Lane::Bf16 => (0x16, 16),
        Lane::F16 => (0x17, 16),
        Lane::I16 => (0x13, 16),
        Lane::I8 => (0x12, 8),
    };
    main.set_u16(0x1c2, cast)?;
    main.set_u8(0x10c, width)?;
    main.set_u8(0x10d, width)?;
    main.set_i32(0x120, i32::from(width))?;
    Ok(main)
}

/// Branch unit word of a compare of each lane against scalar `+0x238`:
/// condition enable, FP32 (`floating`) or I32 lanes, and `comparator`
/// (1 equal, 2 less, 3 greater, 4 magnitude less, 5 magnitude greater).
/// The result is tag bit 0 of each lane.
pub const fn compare_word(floating: bool, comparator: u32) -> u32 { 1 | (floating as u32) << 4 | comparator << 8 }

/// Operation word applied where tag bit 0 equals `tag` (comparator 0
/// equal, ID `tag`, mask 1); every other lane passes the unit unchanged.
pub const fn when_mode(op: u64, arg: u64, tag: u64) -> u64 { op | arg << 4 | 2 << 8 | tag << 24 | 1 << 28 }

/// Operation word taking scalar 0 where tag bit 0 is set and scalar 1
/// elsewhere (comparator 1 always true).
pub const fn choose_mode(op: u64, arg: u64) -> u64 { op | arg << 4 | 2 << 8 | 1 << 10 | 1 << 24 | 1 << 28 | 15 << 36 }
