//! Commit-unit register map. Encoding does not establish compatible fetch or
//! vector data, SRAM ownership, or valid conversion/access-width combinations.

use super::addressing::{COMMIT_BYTES, TensorAddressing};

/// Named conversion codes from the lowered CommitUnit and its SFR store.
/// The encoding alone does not specify rounding or special-value behavior.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Conversion {
    /// Code 0: the commit unit stores the producer's own data type.
    None = 0,
    /// Code 1: the commit unit narrows FP32 to BF16.
    F32ToBf16 = 1,
    /// Code 2: the commit unit narrows FP32 to BF16 behind a ReLU clamp.
    F32ToBf16Relu = 2,
}

impl Conversion {
    /// Numeric field value in the pinned RNGD encoding.
    pub const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::F32ToBf16 => 1,
            Self::F32ToBf16Relu => 2,
        }
    }
}

/// Already-lowered commit configuration. Access widths and tensor layout
/// must be compatible with the selected conversion and upstream producer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Configuration {
    /// Tensor iteration the commit unit walks.
    pub addressing: TensorAddressing,
    /// Input access width in bytes.
    pub in_size: u8,
    /// Conversion the commit unit applies on the way out.
    pub conversion: Conversion,
}

impl Configuration {
    /// Initialize the complete commit block, including the default all-ones
    /// slice-enable bitmap the recovered default carries. Reserved bytes,
    /// padding bytes and the conversion field's high byte hold zero.
    pub fn encode(self) -> [u8; COMMIT_BYTES] {
        let mut block = [0; COMMIT_BYTES];
        self.addressing.write_commit(self.in_size, &mut block);
        block[0] = self.conversion.code();
        block[0x40..].fill(0xff);
        block
    }
}

use super::operand::{
    ReduceAccumulation, ReduceDataPath, ReduceLayerMode, ReduceRounding,
    ReduceRowOperation, ReductionMode,
};
use crate::{Error, Result};

/// Bytes of the reduce-layer accumulator window: the packed `ReduceLayerMode`
/// word, the accumulation initial value, the accumulator indexer limits, the
/// accumulator indexer strides, the `fp_div` mode register and the four
/// one-byte convert and layer mode registers that follow it.
pub const ACCUMULATOR_BLOCK_BYTES: usize = 48;

/// Block offset of the accumulation initial value, which the arithmetic
/// object carries as two thirty-two-bit halves.
pub const ACCUMULATION_INIT_OFFSET: usize = 8;

/// Block offset of the eight sixteen-bit accumulator indexer limits.
pub const INDEXER_LIMIT_OFFSET: usize = 16;

/// Block offset of the eight signed-byte accumulator indexer strides. The
/// `acc_indexer_strides` array spans eight bytes, so the window reaches the
/// `fp_div` mode register at offset 40.
pub const INDEXER_STRIDE_OFFSET: usize = 32;

/// Block offset of the four-byte `fp_div` mode register, which the
/// `VectorArithmeticUnit` field order places straight after
/// `acc_indexer_strides`.
pub const DIVISION_MODE_OFFSET: usize = 40;

/// Block offset of the one-byte `fxp_to_fp_mode`, `fp_to_fxp_mode`,
/// `split_layer_mode` and `concat_layer_mode` registers.
pub const LAYER_MODE_OFFSET: usize = 44;

/// Bits the packed mode word carries between its named field ranges: bit 1
/// below `num_rows`, bits 6 and 7 above `depth`, bit 11 above
/// `accumulation_mode`, bit 13 above `acc_indexer_proceed`, bit 19 above
/// `row0_op_mode` and bit 23 above `row1_op_mode`.
pub const MODE_GAP_BITS: u64 = 0x0000_0000_0088_28c2;

/// Bits the reduce-layer mode word answers on read-back. The
/// `ReduceLayerMode` register spans six bytes and implements the lanes its
/// named fields occupy, `fxp_shift_rounding_mode` apart, so bits 14 and 15,
/// the gap bits between the named ranges and the window's two trailing mode
/// bytes answer zero.
pub const REDUCE_MODE_READBACK: u64 = 0x0000_ffff_ff77_173d;

/// Bits the `fp_div` mode register answers on read-back: seven in its first
/// byte lane, six in its second, four in its third and eight in its fourth.
pub const DIVISION_MODE_READBACK: u32 = 0xff0f_3f7f;

/// Block bytes the reduce-layer SFR view answers once it holds `block`. The
/// storage masks come from the hardware sweep: the mode word keeps every
/// named field except the rounding selection, the `fp_div` register keeps its
/// four lane widths, and the initial value, the indexer limits, the signed
/// byte strides and the four layer mode bytes keep every bit.
pub fn expected_readback(
    block: &[u8; ACCUMULATOR_BLOCK_BYTES],
) -> [u8; ACCUMULATOR_BLOCK_BYTES] {
    let mut expected = *block;
    let mut mode = [0; 8];
    mode.copy_from_slice(&block[..8]);
    let retained = u64::from_le_bytes(mode) & REDUCE_MODE_READBACK;
    expected[..8].copy_from_slice(&retained.to_le_bytes());
    let mut division = [0; 4];
    division.copy_from_slice(&block[DIVISION_MODE_OFFSET..LAYER_MODE_OFFSET]);
    let retained = u32::from_le_bytes(division) & DIVISION_MODE_READBACK;
    expected[DIVISION_MODE_OFFSET..LAYER_MODE_OFFSET]
        .copy_from_slice(&retained.to_le_bytes());
    expected
}

/// SFR offset of the reduce-layer accumulator block. The main register map
/// loads at SFR offset `0x1000`, the arithmetic object begins at map offset
/// `0x230`, and the reduce-layer mode word begins at arithmetic offset
/// `0x180`.
pub const ACCUMULATOR_SFR_OFFSET: u32 = 0x1000 + 0x230 + 0x180;

/// Bytes the accumulator probe publishes at its record address: the case
/// index, the outcome discriminant and the 48 read-back block bytes.
pub const ACCUMULATOR_RECORD_BYTES: usize = 64;

/// Bytes the emitted accumulator control task occupies.
pub const ACCUMULATOR_TASK_BYTES: usize = 768;

/// Task offset holding the 48 payload bytes the probe loads into the SFR.
pub const ACCUMULATOR_PAYLOAD_OFFSET: usize = 0x200;

/// Poll iterations the accumulator probe spends waiting for the queue head to
/// retire its SFR load before it reports [`AccumulatorOutcome::Pending`].
pub const ACCUMULATOR_POLL_BUDGET: u64 = 0x10_0000;

/// TUC command word the probe publishes: opcode 4, LOAD_SFR_FROM_MEMORY,
/// reading its argument from general register 0.
pub const LOAD_SFR_FROM_MEMORY_WORD: u32 = 4 << 25;

/// Accumulator indexer proceed modes named by the pinned indexer formatter at
/// `0x6c7a9d0`. `MatchedOnly` advances the indexer on a matching access;
/// `Always` advances it on every access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexerProceed {
    /// Code 0: the indexer advances on a matched access.
    MatchedOnly,
    /// Code 1: the indexer advances on every access.
    Always,
}

impl IndexerProceed {
    /// Numeric value of the one-bit `acc_indexer_proceed` field.
    pub fn code(self) -> u8 {
        match self {
            Self::MatchedOnly => 0,
            Self::Always => 1,
        }
    }
}

/// Axis along which the reduce layer accumulates. The feed buffer names both
/// `temporal_contraction` and `spatial_contraction`, so the reduce-layer
/// geometry fields carry two distinct shapes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccumulationAxis {
    /// One row feeding a single accumulator column over `accumulation_limit`
    /// iterations, which is the temporal contraction shape.
    Temporal,
    /// The full row tree reducing within one iteration, which is the spatial
    /// contraction shape.
    Spatial,
}

/// Raw reduce-layer geometry fields one accumulation axis selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AxisGeometry {
    /// Two-bit `num_rows` field.
    pub row_count_code: u8,
    /// Two-bit `depth` field.
    pub depth_code: u8,
    /// Sixteen-bit `accumulation_limit` field.
    pub accumulation_limit: u16,
    /// Eight-bit `acc_indexer_base` field.
    pub indexer_base: u8,
}

impl AccumulationAxis {
    /// Geometry fields the probe pairs with this axis. The temporal shape
    /// holds one row and walks 32 accumulator iterations, matching the
    /// 32 temporal accumulator columns the lowering constants publish. The
    /// spatial shape opens the four-row tree at full depth for a single
    /// iteration and starts its indexer at column 8.
    pub fn geometry(self) -> AxisGeometry {
        match self {
            Self::Temporal => AxisGeometry {
                row_count_code: 0,
                depth_code: 0,
                accumulation_limit: 32,
                indexer_base: 0,
            },
            Self::Spatial => AxisGeometry {
                row_count_code: 3,
                depth_code: 3,
                accumulation_limit: 1,
                indexer_base: 8,
            },
        }
    }

    /// Name the axis carries in probe records.
    pub fn name(self) -> &'static str {
        match self {
            Self::Temporal => "temporal",
            Self::Spatial => "spatial",
        }
    }
}

/// Complete reduce-layer accumulator state: the named mode selections, the
/// accumulation initial value and the accumulator indexer walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccumulatorLayer {
    /// Snoop or blocking reduce data path.
    pub data_path: ReduceDataPath,
    /// Temporal or spatial geometry the mode word carries.
    pub axis: AccumulationAxis,
    /// Accumulation mode code 0..=4.
    pub accumulation: ReduceAccumulation,
    /// Accumulator indexer proceed mode.
    pub proceed: IndexerProceed,
    /// Fixed-point shift rounding mode.
    pub rounding: ReduceRounding,
    /// Row 0 and row 1 tree operations.
    pub row_operations: [ReduceRowOperation; 2],
    /// Value the accumulation initial-value word carries across its two
    /// thirty-two-bit halves.
    pub initial_value: u64,
    /// Eight sixteen-bit accumulator indexer limits.
    pub indexer_limits: [u16; 8],
    /// Eight signed-byte accumulator indexer strides.
    pub indexer_strides: [i8; 8],
}

impl AccumulatorLayer {
    /// Pack the reduce-layer mode word from the named selections and the
    /// axis geometry.
    ///
    /// # Errors
    /// Rejects a geometry field wider than its hardware bit range.
    pub fn mode_word(self) -> Result<[u8; 8]> {
        let geometry = self.axis.geometry();
        ReductionMode {
            data_path: self.data_path,
            row_count_code: geometry.row_count_code,
            depth_code: geometry.depth_code,
            accumulation: self.accumulation,
            indexer_always_proceeds: self.proceed == IndexerProceed::Always,
            rounding: self.rounding,
            row_operations: self.row_operations,
            accumulation_limit: geometry.accumulation_limit,
            indexer_base: geometry.indexer_base,
        }
        .encode()
    }

    /// Lay the whole 48-byte accumulator block out in SFR order: mode word,
    /// initial value, eight indexer limits and eight signed indexer strides.
    ///
    /// # Errors
    /// Rejects a mode field wider than its hardware bit range.
    pub fn encode(self) -> Result<[u8; ACCUMULATOR_BLOCK_BYTES]> {
        Ok(block_bytes(
            self.mode_word()?,
            self.initial_value,
            self.indexer_limits,
            self.indexer_strides,
            0,
            [0; 4],
        ))
    }

    /// Lower the named selections onto the raw hardware codes the reduce-layer
    /// mode word carries, so a sweep reads one field table for every case.
    pub fn fields(self) -> AccumulatorFields {
        let geometry = self.axis.geometry();
        AccumulatorFields {
            data_path_code: data_path_code(self.data_path),
            row_count_code: geometry.row_count_code,
            depth_code: geometry.depth_code,
            accumulation_code: accumulation_code(self.accumulation),
            proceed_code: self.proceed.code(),
            rounding_code: rounding_code(self.rounding),
            row_operation_codes: [
                row_operation_code(self.row_operations[0]),
                row_operation_code(self.row_operations[1]),
            ],
            accumulation_limit: geometry.accumulation_limit,
            indexer_base: geometry.indexer_base,
            mode_reserved: 0,
            mode_gaps: 0,
            initial_value: self.initial_value,
            indexer_limits: self.indexer_limits,
            indexer_strides: self.indexer_strides,
            division_mode: 0,
            layer_modes: [0; 4],
        }
    }
}

/// Numeric `data_path` field value the pinned formatter names.
const fn data_path_code(path: ReduceDataPath) -> u8 {
    match path {
        ReduceDataPath::Snoop => 0,
        ReduceDataPath::Blocking => 1,
    }
}

/// Numeric `accumulation_mode` field value the pinned branch table names.
const fn accumulation_code(mode: ReduceAccumulation) -> u8 {
    match mode {
        ReduceAccumulation::Nop => 0,
        ReduceAccumulation::WithReset => 1,
        ReduceAccumulation::WithoutReset => 2,
        ReduceAccumulation::ReadRow => 3,
        ReduceAccumulation::ReadBroadcast => 4,
    }
}

/// Numeric `fxp_shift_rounding_mode` field value the pinned formatter names.
const fn rounding_code(mode: ReduceRounding) -> u8 {
    match mode {
        ReduceRounding::AwayFromZero => 0,
        ReduceRounding::ToNearestEven => 1,
        ReduceRounding::KeepStickyBit => 2,
    }
}

/// Numeric row-operation field value the pinned branch table names.
const fn row_operation_code(operation: ReduceRowOperation) -> u8 {
    match operation {
        ReduceRowOperation::IntAdd => 0,
        ReduceRowOperation::IntMax => 1,
        ReduceRowOperation::IntMin => 2,
        ReduceRowOperation::FloatAdd => 3,
        ReduceRowOperation::FloatMax => 4,
        ReduceRowOperation::FloatMin => 5,
    }
}

/// Lay one 48-byte accumulator window out in SFR order: the six-byte mode
/// register and its two trailing bytes, the two-half initial value, the eight
/// sixteen-bit indexer limits, the eight signed-byte indexer strides, the
/// four-byte `fp_div` register and the four one-byte layer mode registers.
fn block_bytes(
    mode: [u8; 8],
    initial_value: u64,
    indexer_limits: [u16; 8],
    indexer_strides: [i8; 8],
    division_mode: u32,
    layer_modes: [u8; 4],
) -> [u8; ACCUMULATOR_BLOCK_BYTES] {
    let mut block = [0; ACCUMULATOR_BLOCK_BYTES];
    block[..8].copy_from_slice(&mode);
    block[ACCUMULATION_INIT_OFFSET..INDEXER_LIMIT_OFFSET]
        .copy_from_slice(&initial_value.to_le_bytes());
    for (slot, limit) in block[INDEXER_LIMIT_OFFSET..INDEXER_STRIDE_OFFSET]
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(indexer_limits)
    {
        slot.copy_from_slice(&limit.to_le_bytes());
    }
    for (slot, stride) in block[INDEXER_STRIDE_OFFSET..DIVISION_MODE_OFFSET]
        .iter_mut()
        .zip(indexer_strides)
    {
        *slot = u8::from_le_bytes(stride.to_le_bytes());
    }
    block[DIVISION_MODE_OFFSET..LAYER_MODE_OFFSET]
        .copy_from_slice(&division_mode.to_le_bytes());
    block[LAYER_MODE_OFFSET..].copy_from_slice(&layer_modes);
    block
}

/// Raw reduce-layer accumulator state. Every mode selection carries its
/// hardware code, so one sweep reaches the codes the named tables leave open,
/// the four row-count and depth codes, and the full width of the accumulation
/// limit and the accumulator indexer base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccumulatorFields {
    /// One-bit `data_path` code: 0 Snoop, 1 Blocking.
    pub data_path_code: u8,
    /// Two-bit `num_rows` code.
    pub row_count_code: u8,
    /// Two-bit `depth` code.
    pub depth_code: u8,
    /// Three-bit `accumulation_mode` code.
    pub accumulation_code: u8,
    /// One-bit `acc_indexer_proceed` code.
    pub proceed_code: u8,
    /// Two-bit `fxp_shift_rounding_mode` code.
    pub rounding_code: u8,
    /// Three-bit `row0_op_mode` and `row1_op_mode` codes.
    pub row_operation_codes: [u8; 2],
    /// Sixteen-bit `accumulation_limit` field.
    pub accumulation_limit: u16,
    /// Eight-bit `acc_indexer_base` field.
    pub indexer_base: u8,
    /// Halfword the window carries past the six-byte mode register.
    pub mode_reserved: u16,
    /// Bits the packed mode word carries between its named field ranges,
    /// inside `MODE_GAP_BITS`.
    pub mode_gaps: u64,
    /// Value the accumulation initial-value word carries across its two
    /// thirty-two-bit halves.
    pub initial_value: u64,
    /// Eight sixteen-bit accumulator indexer limits.
    pub indexer_limits: [u16; 8],
    /// Eight signed-byte accumulator indexer strides.
    pub indexer_strides: [i8; 8],
    /// Four-byte `fp_div` mode register the window reaches past the stride
    /// array.
    pub division_mode: u32,
    /// One-byte `fxp_to_fp_mode`, `fp_to_fxp_mode`, `split_layer_mode` and
    /// `concat_layer_mode` registers the window closes with.
    pub layer_modes: [u8; 4],
}

impl AccumulatorFields {
    /// Pack the reduce-layer mode word straight from the raw codes.
    ///
    /// # Errors
    /// Rejects a code wider than its hardware bit range and a gap selection
    /// that reaches a bit one named field owns.
    pub fn mode_word(self) -> Result<[u8; 8]> {
        if self.mode_gaps & !MODE_GAP_BITS != 0 {
            return Err(Error::Invalid(
                "accumulator mode gap bits reach a named field range",
            ));
        }
        let mut word = ReduceLayerMode {
            data_path: u64::from(self.data_path_code),
            num_rows: u64::from(self.row_count_code),
            depth: u64::from(self.depth_code),
            accumulation_mode: u64::from(self.accumulation_code),
            acc_indexer_proceed: u64::from(self.proceed_code),
            fxp_shift_rounding_mode: u64::from(self.rounding_code),
            row0_op_mode: u64::from(self.row_operation_codes[0]),
            row1_op_mode: u64::from(self.row_operation_codes[1]),
            accumulation_limit: u64::from(self.accumulation_limit),
            acc_indexer_base: u64::from(self.indexer_base),
        }
        .encode()?;
        let mut packed = [0; 8];
        packed.copy_from_slice(&word);
        let filled = u64::from_le_bytes(packed) | self.mode_gaps;
        word.copy_from_slice(&filled.to_le_bytes());
        word[6..].copy_from_slice(&self.mode_reserved.to_le_bytes());
        Ok(word)
    }

    /// Lay the whole 48-byte accumulator window out in SFR order: mode word,
    /// initial value, eight indexer limits, eight signed-byte indexer
    /// strides, the `fp_div` register and the four layer mode bytes.
    ///
    /// # Errors
    /// Rejects a code wider than its hardware bit range.
    pub fn encode(self) -> Result<[u8; ACCUMULATOR_BLOCK_BYTES]> {
        Ok(block_bytes(
            self.mode_word()?,
            self.initial_value,
            self.indexer_limits,
            self.indexer_strides,
            self.division_mode,
            self.layer_modes,
        ))
    }

    /// Block bytes the reduce-layer SFR view answers once it holds this
    /// window.
    ///
    /// # Errors
    /// Rejects a code wider than its hardware bit range.
    pub fn readback(self) -> Result<[u8; ACCUMULATOR_BLOCK_BYTES]> {
        Ok(expected_readback(&self.encode()?))
    }
}

/// Response the accumulator probe records for one reduce-layer mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccumulatorOutcome {
    /// The controller retires the SFR load and the task reads the block back.
    Retired,
    /// The queue holds other work at the moment the task starts.
    QueueBusy,
    /// The controller holds the SFR load for the whole poll budget.
    Pending,
    /// The stack pointer sits outside the 24-bit SFR source range.
    UnsuitableStack,
}

impl AccumulatorOutcome {
    /// Read one record [`accumulator_probe`] writes: the case index, the
    /// outcome, and the 48 bytes the SFR view reports.
    ///
    /// # Errors
    /// Rejects a case index wider than 16 bits and an unknown status word.
    pub fn decode(
        record: &[u8; ACCUMULATOR_RECORD_BYTES],
    ) -> Result<(u16, Self, [u8; ACCUMULATOR_BLOCK_BYTES])> {
        let word = |index: usize| {
            let mut bytes = [0; 8];
            bytes.copy_from_slice(&record[index * 8..index * 8 + 8]);
            u64::from_le_bytes(bytes)
        };
        let case = u16::try_from(word(0))
            .map_err(|_| Error::Invalid("accumulator case index exceeds 16 bits"))?;
        let outcome = match word(1) {
            0 => Self::Retired,
            1 => Self::QueueBusy,
            2 => Self::Pending,
            3 => Self::UnsuitableStack,
            _ => return Err(Error::Invalid("unknown accumulator probe status")),
        };
        let mut block = [0; ACCUMULATOR_BLOCK_BYTES];
        block.copy_from_slice(&record[16..]);
        Ok((case, outcome, block))
    }

    /// Name the outcome carries in probe records.
    pub fn name(self) -> &'static str {
        match self {
            Self::Retired => "Retired",
            Self::QueueBusy => "QueueBusy",
            Self::Pending => "Pending",
            Self::UnsuitableStack => "UnsuitableStack",
        }
    }
}

fn signed_bits(value: i32) -> u32 {
    u32::from_le_bytes(value.to_le_bytes())
}

fn movz(register: u32, immediate: u16, shift: u32) -> u32 {
    0xd280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn movk(register: u32, immediate: u16, shift: u32) -> u32 {
    0xf280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn movz_word(register: u32, immediate: u16, shift: u32) -> u32 {
    0x5280_0000 | (shift << 21) | (u32::from(immediate) << 5) | register
}

fn branch(delta: i32) -> u32 {
    0x1400_0000 | (signed_bits(delta) & 0x03ff_ffff)
}

fn branch_if(delta: i32, condition: u32) -> u32 {
    0x5400_0000 | ((signed_bits(delta) & 0x0007_ffff) << 5) | condition
}

fn compare_branch_nonzero(register: u32, delta: i32) -> u32 {
    0xb500_0000 | ((signed_bits(delta) & 0x0007_ffff) << 5) | register
}

/// `ldr x<value>, [x<base>], #8`.
fn load_post_increment(value: u32, base: u32) -> u32 {
    0xf840_0400 | (8 << 12) | (base << 5) | value
}

/// `str x<value>, [x<base>], #8`.
fn store_post_increment(value: u32, base: u32) -> u32 {
    0xf800_0400 | (8 << 12) | (base << 5) | value
}

fn address_of(register: u32, delta: i32) -> u32 {
    let delta = signed_bits(delta);
    0x1000_0000
        | ((delta & 3) << 29)
        | (((delta >> 2) & 0x0007_ffff) << 5)
        | register
}

/// Emit an ARM control task that loads one reduce-layer accumulator block
/// into the SFR and publishes what the SFR view reports back.
///
/// The task reserves 64 stack bytes, copies the appended payload into that
/// window, cleans it, publishes a LOAD_SFR_FROM_MEMORY command naming
/// [`ACCUMULATOR_SFR_OFFSET`], polls the queue head for retirement, reads the
/// block back through the PE slice-0 SFR view at `TUC_SFR_BASE +
/// ACCUMULATOR_SFR_OFFSET`, and writes a 64-byte record to caller-owned DRAM.
/// The record holds the case index at offset 0, the outcome at offset 8 and
/// the 48 read-back bytes at offset 16, so the read-back cursor stays clear of
/// the reserved stack window. Every path reaches `exit(0)` through the pinned
/// firmware coroutine, so one held command leaves the session usable for the
/// next mode.
///
/// # Errors
/// Rejects a record address outside a 64-byte boundary and a zero record
/// address.
pub fn accumulator_probe(
    case: u16,
    block: &[u8; ACCUMULATOR_BLOCK_BYTES],
    record: u64,
) -> Result<[u8; ACCUMULATOR_TASK_BYTES]> {
    if record == 0 || !record.is_multiple_of(64) {
        return Err(Error::Invalid(
            "accumulator record needs a 64-byte alignment",
        ));
    }
    let address = record.to_le_bytes();
    let part = |index: usize| {
        u16::from_le_bytes([address[index * 2], address[index * 2 + 1]])
    };
    let sfr_address = ACCUMULATOR_SFR_OFFSET + 0xff_0000;
    let sfr = sfr_address.to_le_bytes();
    let qwords = u16::try_from(ACCUMULATOR_BLOCK_BYTES / 8)
        .map_err(|_| Error::Invalid("accumulator payload exceeds the size field"))?;
    let readback = ACCUMULATOR_SFR_OFFSET.to_le_bytes();
    let budget = ACCUMULATOR_POLL_BUDGET.to_le_bytes();
    let payload = i32::try_from(ACCUMULATOR_PAYLOAD_OFFSET)
        .map_err(|_| Error::Invalid("accumulator payload offset exceeds a word"))?;
    let words: [u32; 73] = [
        // 0x00: x10 = TUC base, x16 = record address.
        movz(10, 0, 0),
        movk(10, 0x0c00, 1),
        movz(16, part(0), 0),
        movk(16, part(1), 1),
        movk(16, part(2), 2),
        movk(16, part(3), 3),
        // 0x18: reserve the payload window and reject a wide stack pointer.
        0xd101_03ff,
        0x9100_03e3,
        0xd358_fc64,
        compare_branch_nonzero(4, 50 - 9),
        // 0x28: an occupied queue answers QueueBusy.
        0xf940_114b,
        0xf940_154c,
        0xeb0c_017f,
        branch_if(48 - 13, 1),
        // 0x38: copy the appended payload into the stack window.
        address_of(5, payload - 56),
        movz(6, qwords, 0),
        load_post_increment(7, 5),
        store_post_increment(7, 3),
        0xd100_04c6,
        compare_branch_nonzero(6, 16 - 19),
        // 0x50: clean both lines the window covers.
        0x9100_03e3,
        0xd50b_7a23,
        0x9101_0063,
        0xd50b_7a23,
        0xd503_3f9f,
        // 0x64: argument word: stack source, payload size, SFR address.
        0x9100_03e3,
        movz(1, u16::from(qwords) << 8, 1),
        movk(1, u16::from_le_bytes([sfr[0], sfr[1]]), 2),
        movk(1, u16::from_le_bytes([sfr[2], sfr[3]]), 3),
        0xaa03_0021,
        0xf901_0141,
        // 0x7c: publish LOAD_SFR_FROM_MEMORY at the tail and advance it.
        0x9104_014d,
        0x8b0c_09ae,
        movz_word(1, 0x0800, 1),
        0xb900_01c1,
        0x9100_058c,
        0x9240_158c,
        0xd503_3f9f,
        0xf900_154c,
        // 0x9c: bounded poll for the head to reach the published tail.
        movz(15, u16::from_le_bytes([budget[0], budget[1]]), 0),
        movk(15, u16::from_le_bytes([budget[2], budget[3]]), 1),
        0xf940_114b,
        0xeb0c_017f,
        branch_if(52 - 43, 0),
        0xf100_05ef,
        branch_if(41 - 45, 1),
        // 0xb8: exhausted budget, occupied queue and wide stack statuses.
        movz(2, 2, 0),
        branch(62 - 47),
        movz(2, 1, 0),
        branch(62 - 49),
        movz(2, 3, 0),
        branch(62 - 51),
        // 0xd0: read the block back through the slice-0 SFR view.
        0xd503_3f9f,
        movz(17, u16::from_le_bytes([readback[0], readback[1]]), 0),
        movk(17, 0x0e00, 1),
        0x9100_4205,
        movz(6, qwords, 0),
        load_post_increment(7, 17),
        store_post_increment(7, 5),
        0xd100_04c6,
        compare_branch_nonzero(6, 57 - 60),
        movz(2, 0, 0),
        // 0xf8: publish the record and clean its single cache line.
        movz(3, case, 0),
        0xf900_0203,
        0xf900_0602,
        0xd503_3f9f,
        0xd50b_7a30,
        0xd503_3f9f,
        // 0x110: release the window and exit(0) through the firmware.
        0x9101_03ff,
        0xd280_0000,
        0x5282_1809,
        0x72a0_0029,
        0xd61f_0120,
    ];
    let mut bytes = [0; ACCUMULATOR_TASK_BYTES];
    for (output, word) in
        bytes[..words.len() * 4].as_chunks_mut::<4>().0.iter_mut().zip(words)
    {
        output.copy_from_slice(&word.to_le_bytes());
    }
    bytes[ACCUMULATOR_PAYLOAD_OFFSET
        ..ACCUMULATOR_PAYLOAD_OFFSET + ACCUMULATOR_BLOCK_BYTES]
        .copy_from_slice(block);
    Ok(bytes)
}

#[cfg(test)]
mod accumulator_tests {
    use super::*;

    const RECORD: u64 = 0xc010_9600_00;

    fn layer() -> AccumulatorLayer {
        AccumulatorLayer {
            data_path: ReduceDataPath::Snoop,
            axis: AccumulationAxis::Spatial,
            accumulation: ReduceAccumulation::ReadBroadcast,
            proceed: IndexerProceed::Always,
            rounding: ReduceRounding::KeepStickyBit,
            row_operations: [
                ReduceRowOperation::FloatMax,
                ReduceRowOperation::IntMin,
            ],
            initial_value: 0x0123_4567_89ab_cdef,
            indexer_limits: [1, 2, 3, 4, 5, 6, 7, 8],
            indexer_strides: [-1, 2, -3, 4, -5, 6, -7, 8],
        }
    }

    fn word(task: &[u8; ACCUMULATOR_TASK_BYTES], index: usize) -> u32 {
        let mut bytes = [0; 4];
        bytes.copy_from_slice(&task[index * 4..index * 4 + 4]);
        u32::from_le_bytes(bytes)
    }

    #[test]
    fn mode_word_places_every_named_field_at_its_recovered_bit_range() {
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&layer().mode_word().expect("mode word"));
        let packed = u64::from_le_bytes(bytes);
        assert_eq!(packed & 1, 0, "Snoop data path");
        assert_eq!((packed >> 2) & 3, 3, "spatial row count");
        assert_eq!((packed >> 4) & 3, 3, "spatial depth");
        assert_eq!((packed >> 8) & 7, 4, "ReadBroadcast accumulation");
        assert_eq!((packed >> 12) & 1, 1, "Always proceed");
        assert_eq!((packed >> 14) & 3, 2, "KeepStickyBit rounding");
        assert_eq!((packed >> 16) & 7, 4, "row 0 FloatMax");
        assert_eq!((packed >> 20) & 7, 2, "row 1 IntMin");
        assert_eq!((packed >> 24) & 0xffff, 1, "spatial accumulation limit");
        assert_eq!((packed >> 40) & 0xff, 8, "spatial indexer base");
    }

    #[test]
    fn temporal_and_spatial_axes_carry_distinct_geometry() {
        let temporal = AccumulationAxis::Temporal.geometry();
        let spatial = AccumulationAxis::Spatial.geometry();
        assert_eq!(temporal.accumulation_limit, 32);
        assert_eq!(temporal.row_count_code, 0);
        assert_eq!(spatial.accumulation_limit, 1);
        assert_eq!(spatial.row_count_code, 3);
        assert_ne!(temporal.indexer_base, spatial.indexer_base);
    }

    #[test]
    fn block_lays_mode_init_limits_and_strides_out_in_sfr_order() {
        let block = layer().encode().expect("block");
        assert_eq!(&block[..8], &layer().mode_word().expect("mode word"));
        assert_eq!(&block[8..16], &0x0123_4567_89ab_cdef_u64.to_le_bytes());
        assert_eq!(&block[16..20], &[1, 0, 2, 0]);
        assert_eq!(&block[32..40], &[0xff, 2, 0xfd, 4, 0xfb, 6, 0xf9, 8]);
        assert_eq!(&block[40..], &[0; 8]);
    }

    #[test]
    fn the_read_back_model_keeps_every_field_the_sfr_view_answers() {
        let block = layer().encode().expect("block");
        let expected = expected_readback(&block);
        assert_eq!(&expected[8..40], &block[8..40], "storage holds its bits");
        let mut word = [0; 8];
        word.copy_from_slice(&expected[..8]);
        let packed = u64::from_le_bytes(word);
        assert_eq!((packed >> 14) & 3, 0, "the rounding lanes answer zero");
        assert_eq!((packed >> 8) & 7, 4, "the accumulation mode answers back");
        assert_eq!((packed >> 12) & 1, 1, "the proceed mode answers back");
    }

    #[test]
    fn the_read_back_model_drops_every_mode_word_gap_bit() {
        let mut fields = layer().fields();
        fields.mode_gaps = MODE_GAP_BITS;
        let mut written = [0; 8];
        written.copy_from_slice(&fields.mode_word().expect("mode word")[..8]);
        assert_eq!(
            u64::from_le_bytes(written) & MODE_GAP_BITS,
            MODE_GAP_BITS,
            "the encoder carries every gap bit"
        );
        let expected = fields.readback().expect("read-back model");
        let mut answered = [0; 8];
        answered.copy_from_slice(&expected[..8]);
        assert_eq!(
            u64::from_le_bytes(answered) & MODE_GAP_BITS,
            0,
            "the gap lanes answer zero"
        );
    }

    #[test]
    fn the_mode_word_rejects_a_gap_selection_that_reaches_a_named_field() {
        let mut fields = layer().fields();
        fields.mode_gaps = 1;
        assert!(fields.mode_word().is_err(), "bit 0 belongs to data_path");
    }

    #[test]
    fn the_read_back_model_keeps_the_division_and_layer_mode_lanes() {
        let mut fields = layer().fields();
        fields.mode_reserved = 0xffff;
        fields.division_mode = 0xffff_ffff;
        fields.layer_modes = [0xff; 4];
        let expected = fields.readback().expect("read-back model");
        assert_eq!(&expected[6..8], &[0, 0], "the mode register spans six bytes");
        assert_eq!(&expected[40..44], &[0x7f, 0x3f, 0x0f, 0xff], "fp_div lanes");
        assert_eq!(&expected[44..], &[0xff; 4], "the layer mode bytes answer");
    }

    #[test]
    fn probe_appends_the_block_it_loads() {
        let block = layer().encode().expect("block");
        let task = accumulator_probe(7, &block, RECORD).expect("task");
        assert_eq!(
            &task[ACCUMULATOR_PAYLOAD_OFFSET
                ..ACCUMULATOR_PAYLOAD_OFFSET + ACCUMULATOR_BLOCK_BYTES],
            &block
        );
    }

    #[test]
    fn probe_publishes_the_load_sfr_from_memory_command_word() {
        let block = layer().encode().expect("block");
        let task = accumulator_probe(0, &block, RECORD).expect("task");
        let immediate = (word(&task, 33) >> 5) & 0xffff;
        assert_eq!(immediate << 16, LOAD_SFR_FROM_MEMORY_WORD);
    }

    #[test]
    fn probe_names_the_reduce_layer_sfr_address_on_both_sides() {
        let block = layer().encode().expect("block");
        let task = accumulator_probe(0, &block, RECORD).expect("task");
        let low = (word(&task, 27) >> 5) & 0xffff;
        let high = (word(&task, 28) >> 5) & 0xffff;
        assert_eq!((high << 16) | low, ACCUMULATOR_SFR_OFFSET + 0xff_0000);
        let readback_low = (word(&task, 53) >> 5) & 0xffff;
        let readback_high = (word(&task, 54) >> 5) & 0xffff;
        assert_eq!((readback_high << 16) | readback_low, 0x0e00_0000 + ACCUMULATOR_SFR_OFFSET);
    }

    #[test]
    fn probe_materializes_the_record_address_as_four_halfwords() {
        let block = layer().encode().expect("block");
        let record = 0xc010_9600_40_u64;
        let task = accumulator_probe(3, &block, record).expect("task");
        let mut rebuilt = 0_u64;
        for (index, slot) in (2..6).enumerate() {
            let immediate = u64::from((word(&task, slot) >> 5) & 0xffff);
            rebuilt |= immediate << (16 * index);
        }
        assert_eq!(rebuilt, record);
    }

    #[test]
    fn probe_branches_land_on_their_status_writers() {
        let block = layer().encode().expect("block");
        let task = accumulator_probe(0, &block, RECORD).expect("task");
        let target = |index: usize| {
            let raw = word(&task, index);
            let delta = (raw >> 5) & 0x0007_ffff;
            let delta = if delta & 0x0004_0000 == 0 {
                i64::from(delta)
            } else {
                i64::from(delta) - 0x0008_0000
            };
            usize::try_from(i64::try_from(index).expect("index") + delta)
                .expect("branch target")
        };
        assert_eq!(word(&task, target(9)), movz(2, 3, 0), "wide stack");
        assert_eq!(word(&task, target(13)), movz(2, 1, 0), "queue busy");
        assert_eq!(word(&task, target(43)), 0xd503_3f9f, "readback");
        assert_eq!(word(&task, target(45)), 0xf940_114b, "poll edge");
    }

    #[test]
    fn readback_loop_stores_into_the_caller_owned_record_window() {
        let block = layer().encode().expect("block");
        let task = accumulator_probe(0, &block, RECORD).expect("task");
        assert_eq!(word(&task, 55), 0x9100_4205, "x5 = record + 16");
        assert_eq!(word(&task, 57), load_post_increment(7, 17), "SFR source");
        assert_eq!(
            word(&task, 58),
            store_post_increment(7, 5),
            "the block lands in the record, clear of the stack window"
        );
        assert_ne!(
            word(&task, 58),
            word(&task, 17),
            "the readback store and the payload store own distinct bases"
        );
    }

    #[test]
    fn typed_layer_and_raw_fields_pack_the_same_mode_word() {
        let typed = layer().mode_word().expect("typed mode word");
        let raw = layer().fields().mode_word().expect("raw mode word");
        assert_eq!(typed, raw);
        assert_eq!(layer().encode().expect("typed"), layer().fields().encode().expect("raw"));
    }

    #[test]
    fn raw_fields_reach_the_codes_the_named_tables_leave_open() {
        let mut fields = layer().fields();
        fields.accumulation_code = 7;
        fields.rounding_code = 3;
        fields.row_operation_codes = [6, 7];
        fields.row_count_code = 1;
        fields.depth_code = 2;
        fields.accumulation_limit = 0xffff;
        fields.indexer_base = 0xff;
        fields.data_path_code = 1;
        let mut bytes = [0; 8];
        bytes.copy_from_slice(&fields.mode_word().expect("raw mode word"));
        let packed = u64::from_le_bytes(bytes);
        assert_eq!(packed & 1, 1, "Blocking data path");
        assert_eq!((packed >> 2) & 3, 1, "row count code 1");
        assert_eq!((packed >> 4) & 3, 2, "depth code 2");
        assert_eq!((packed >> 8) & 7, 7, "accumulation code 7");
        assert_eq!((packed >> 14) & 3, 3, "rounding code 3");
        assert_eq!((packed >> 16) & 7, 6, "row 0 code 6");
        assert_eq!((packed >> 20) & 7, 7, "row 1 code 7");
        assert_eq!((packed >> 24) & 0xffff, 0xffff, "full accumulation limit");
        assert_eq!((packed >> 40) & 0xff, 0xff, "full indexer base");
    }

    #[test]
    fn raw_fields_reject_a_code_wider_than_its_bit_range() {
        let mut fields = layer().fields();
        fields.accumulation_code = 8;
        assert!(fields.encode().is_err());
        let mut fields = layer().fields();
        fields.rounding_code = 4;
        assert!(fields.encode().is_err());
        let mut fields = layer().fields();
        fields.row_operation_codes = [8, 0];
        assert!(fields.encode().is_err());
    }

    #[test]
    fn signed_indexer_strides_survive_the_block_layout() {
        let mut fields = layer().fields();
        fields.indexer_strides = [i8::MIN, i8::MAX, -1, 1, -16, 16, -64, 64];
        let block = fields.encode().expect("block");
        assert_eq!(&block[32..36], &[0x80, 0x7f, 0xff, 0x01]);
        assert_eq!(&block[36..40], &[0xf0, 0x10, 0xc0, 0x40]);
        assert_eq!(&block[40..], &[0; 8], "the stride array closes at offset 40");
    }

    #[test]
    fn probe_exits_zero_through_the_pinned_firmware_coroutine() {
        let block = layer().encode().expect("block");
        let task = accumulator_probe(0, &block, RECORD).expect("task");
        assert_eq!(&task[276..292], &super::super::task::exit(0));
    }

    #[test]
    fn misaligned_records_are_rejected() {
        let block = layer().encode().expect("block");
        assert!(accumulator_probe(0, &block, 0xc010_9600_20).is_err());
        assert!(accumulator_probe(0, &block, 0).is_err());
    }

    #[test]
    fn records_decode_into_outcomes_and_the_read_back_block() {
        let mut record = [0; ACCUMULATOR_RECORD_BYTES];
        record[0] = 9;
        record[8] = 2;
        record[16] = 0x5a;
        let (case, outcome, block) =
            AccumulatorOutcome::decode(&record).expect("record");
        assert_eq!(case, 9);
        assert_eq!(outcome, AccumulatorOutcome::Pending);
        assert_eq!(block[0], 0x5a);
        record[8] = 7;
        assert!(AccumulatorOutcome::decode(&record).is_err());
    }
}
