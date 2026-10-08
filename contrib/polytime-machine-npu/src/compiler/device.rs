//! Native RNGD device instructions for stage set compilation.

use crate::compiler::isa::{
    Condition, DirectDmaDescriptor, Label, MainSfrImage, RngdAssembler,
    TucCommand, TucOperand, Width,
};
use wasm_direct_core::math::quantized::Mxfp4Planes;

/// RNGD SRAM has sixteen physical 32 KiB pages. Each table byte combines
/// the physical page index with the enabled bit at bit seven.
pub const fn sram_page_table() -> [u8; 128] {
    let mut pages = [0x80; 128];
    let mut physical = 0;
    while physical < 16 {
        pages[physical] = 0x80 | physical as u8;
        physical += 1;
    }
    pages
}

mod bf16_projection;
pub use bf16_projection::{
    NativeBf16BranchProjection, NativeBf16BranchProjectionSlots,
    NativeExactBf16Projection, NativeExactBf16ProjectionSlots,
    NativeExactIndexedBf16ProjectionSlots,
};
mod source_elementary;
pub use source_elementary::{
    NativeBf16Activation, NativeFp32VectorMutation,
    NativeFp32VectorMutationSlots, NativePortableExpRegisters,
    NativePortableSiluMul, NativePortableSiluMulSlots,
};
mod source_attention;
pub use source_attention::{
    NativeSplitBf16OnlineAttention, NativeSplitBf16OnlineAttentionSlots,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16DotTile {
    pub input_address: u64,
    pub packed_weight_address: u64,
    pub output_address: u64,
}

/// Configuration and DMA descriptors consumed by one device tensor command
/// sequence. Control instructions enqueue these in the stated order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16DotConfiguration {
    pub main_sfr: MainSfrImage,
    /// Output initialization, input broadcast, packed weight distribution,
    /// and FP32 output readback, in that order.
    pub dma: [DirectDmaDescriptor; 4],
    pub commands: [TucCommand; 12],
    pub register_file_operands: [u64; 3],
}

/// One X0 pointer-table entry of a stage and a compile-time checked tensor
/// slice.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TensorSlot {
    pub table_slot: u32,
    pub offset: u64,
    pub block_bytes: u64,
}

impl TensorSlot {
    pub(crate) fn check(self, bytes: u64) -> Result<(), String> {
        let end = self
            .offset
            .checked_add(bytes)
            .ok_or("tensor slot displacement overflows")?;
        if bytes == 0 || end > self.block_bytes {
            return Err(format!(
                "stage table slot {} lacks {bytes} bytes at offset {}",
                self.table_slot, self.offset
            ));
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16DotSlots {
    pub input: TensorSlot,
    pub packed_weights: TensorSlot,
    pub output: TensorSlot,
}

impl NativeBf16DotSlots {
    pub fn new(
        input: TensorSlot,
        packed_weights: TensorSlot,
        output: TensorSlot,
    ) -> Result<Self, String> {
        let slices = [
            (input, NativeBf16DotTile::INPUT_BYTES),
            (packed_weights, NativeBf16DotTile::PACKED_WEIGHT_BYTES),
            (output, NativeBf16DotTile::OUTPUT_BYTES),
        ];
        for (slice, bytes) in slices {
            slice.check(bytes)?;
        }
        for first in 0..slices.len() {
            for second in first + 1..slices.len() {
                let (left, left_bytes) = slices[first];
                let (right, right_bytes) = slices[second];
                if left.table_slot == right.table_slot
                    && left.offset < right.offset + right_bytes
                    && right.offset < left.offset + left_bytes
                {
                    return Err(String::from(
                        "stage BF16 dot tensor slices overlap",
                    ));
                }
            }
        }
        Ok(Self {
            input,
            packed_weights,
            output,
        })
    }
}

/// Device bytes remain an stage task image.
/// The stage loader must preserve the alignment recorded here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeDeviceTask {
    pub bytes: Vec<u8>,
    pub required_load_alignment: u64,
}

/// Device-local source-order BF16 matrix/vector arithmetic. Each column
/// performs one separately rounded FP32 multiplication and addition, exactly
/// in increasing column order. The grouped Tensor/DPE route remains the
/// throughput path after numerical equivalence is established.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeExactSerialBf16Gemv {
    pub rows: u64,
    pub columns: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeExactSerialBf16GemvSlots {
    pub input_fp32: TensorSlot,
    pub weights_bf16: TensorSlot,
    pub output_fp32: TensorSlot,
}

/// Source-order MXFP4 matrix product over the two checkpoint planes. The
/// source row view selects one row out of each `source_row_stride` physical
/// rows; this also describes an interleaved gate/up tensor without naming
/// either operation. Every decoded value comes from `Mxfp4Planes::get`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeExactSerialMxfp4Gemv {
    pub rows: u64,
    pub columns: u64,
    pub source_row_stride: u64,
    pub source_row_offset: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeExactSerialMxfp4GemvSlots {
    pub input_fp32: TensorSlot,
    pub blocks_u8: TensorSlot,
    pub scales_u8: TensorSlot,
    pub bias_fp32: Option<TensorSlot>,
    pub output_fp32: TensorSlot,
}

fn source_mxfp4_bits(exponent: u8, code: u8) -> Result<u32, String> {
    let blocks = [code | (code << 4); 16];
    let scale = [exponent];
    let decoder = Mxfp4Planes::new(&blocks, &scale)
        .ok_or("source MXFP4 decode table has invalid planes")?;
    Ok(decoder
        .get(0)
        .ok_or("source MXFP4 decode table lacks an element")?
        .to_bits())
}

impl NativeExactSerialMxfp4Gemv {
    pub fn new(
        rows: u64,
        columns: u64,
        source_row_stride: u64,
        source_row_offset: u64,
    ) -> Result<Self, String> {
        if rows == 0
            || columns == 0
            || columns % 32 != 0
            || source_row_stride == 0
            || source_row_offset >= source_row_stride
        {
            return Err(String::from(
                "MXFP4 row geometry needs positive rows, whole 32-value blocks, and a selected source row",
            ));
        }
        let physical_rows = (rows - 1)
            .checked_mul(source_row_stride)
            .and_then(|count| count.checked_add(source_row_offset))
            .and_then(|count| count.checked_add(1))
            .ok_or("MXFP4 physical row count overflows")?;
        physical_rows
            .checked_mul(columns / 2)
            .ok_or("MXFP4 code plane byte count overflows")?;
        physical_rows
            .checked_mul(columns / 32)
            .ok_or("MXFP4 scale plane byte count overflows")?;
        columns
            .checked_mul(4)
            .ok_or("MXFP4 input byte count overflows")?;
        rows.checked_mul(4)
            .ok_or("MXFP4 output byte count overflows")?;
        Ok(Self {
            rows,
            columns,
            source_row_stride,
            source_row_offset,
        })
    }

    /// Emit one independently rounded FP32 multiply/add per increasing
    /// column. The 16,384-byte lookup image is generated from the same
    /// portable decoder used by the source function, including subnormals.
    pub fn emit_slot_bound_task(
        &self,
        slots: NativeExactSerialMxfp4GemvSlots,
    ) -> Result<NativeDeviceTask, String> {
        let checked = Self::new(
            self.rows,
            self.columns,
            self.source_row_stride,
            self.source_row_offset,
        )?;
        let physical_rows = (checked.rows - 1) * checked.source_row_stride
            + checked.source_row_offset
            + 1;
        let spans = [
            (Some(slots.input_fp32), checked.columns * 4),
            (Some(slots.blocks_u8), physical_rows * (checked.columns / 2)),
            (
                Some(slots.scales_u8),
                physical_rows * (checked.columns / 32),
            ),
            (slots.bias_fp32, checked.rows * 4),
            (Some(slots.output_fp32), checked.rows * 4),
        ];
        for (slice, bytes) in spans {
            if let Some(slice) = slice {
                slice.check(bytes)?;
            }
        }
        for left in 0..spans.len() {
            for right in left + 1..spans.len() {
                let (Some(a), a_bytes) = spans[left] else {
                    continue;
                };
                let (Some(b), b_bytes) = spans[right] else {
                    continue;
                };
                if a.table_slot == b.table_slot
                    && a.offset
                        < b.offset
                            .checked_add(b_bytes)
                            .ok_or("MXFP4 stage slice overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("MXFP4 stage slice overflows")?
                {
                    return Err(String::from(
                        "MXFP4 stage source and output slices overlap",
                    ));
                }
            }
        }
        let mut a = RngdAssembler::new();
        let mut bind =
            |register: u8, slice: TensorSlot| -> Result<(), String> {
                a.stage_hbm_slot(register, 0, slice.table_slot, 18)?;
                if slice.offset != 0 {
                    a.mov_imm64(18, slice.offset)?;
                    a.add_reg64(register, register, 18)?;
                }
                Ok(())
            };
        bind(1, slots.input_fp32)?;
        bind(2, slots.blocks_u8)?;
        bind(3, slots.scales_u8)?;
        bind(4, slots.output_fp32)?;
        if let Some(slice) = slots.bias_fp32 {
            bind(19, slice)?;
        }
        let code_row_bytes = checked.columns / 2;
        let scale_row_bytes = checked.columns / 32;
        let code_start = checked.source_row_offset * code_row_bytes;
        let scale_start = checked.source_row_offset * scale_row_bytes;
        for (register, start) in [(2, code_start), (3, scale_start)] {
            if start != 0 {
                a.mov_imm64(18, start)?;
                a.add_reg64(register, register, 18)?;
            }
        }
        a.fpcr_ieee_nearest();
        a.mov_reg64(20, 4)?;
        a.mov_imm64(5, checked.rows)?;
        a.mov_imm64(6, checked.columns)?;
        a.mov_imm64(7, 0)?;
        a.mov_imm64(21, code_row_bytes * checked.source_row_stride)?;
        a.mov_imm64(22, scale_row_bytes * checked.source_row_stride)?;
        a.mov_imm64(26, 1)?;
        a.mov_imm64(27, 15)?;
        let decode_table = a.label();
        a.adr(12, decode_table)?;
        let row_loop = a.label();
        let row_done = a.label();
        let column_loop = a.label();
        let column_done = a.label();
        let low_nibble = a.label();
        let nibble_done = a.label();
        a.bind(row_loop)?;
        a.cmp_reg64(7, 5)?;
        a.b_cond(Condition::Cs, row_done)?;
        a.mov_reg64(9, 1)?;
        a.mov_imm64(8, 0)?;
        a.fmov_s_from_w(0, 31)?;
        a.bind(column_loop)?;
        a.cmp_reg64(8, 6)?;
        a.b_cond(Condition::Cs, column_done)?;
        a.lsr_imm64(17, 8, 1)?;
        a.add_reg64(10, 2, 17)?;
        a.load(Width::Byte, 13, 10, 0)?;
        a.and_reg64(17, 8, 26)?;
        a.cmp_imm64(17, 0)?;
        a.b_cond(Condition::Eq, low_nibble)?;
        a.lsr_imm64(13, 13, 4)?;
        a.b(nibble_done)?;
        a.bind(low_nibble)?;
        a.and_reg64(13, 13, 27)?;
        a.bind(nibble_done)?;
        a.lsr_imm64(17, 8, 5)?;
        a.add_reg64(11, 3, 17)?;
        a.load(Width::Byte, 14, 11, 0)?;
        a.lsl_imm64(16, 14, 4)?;
        a.orr_reg64(16, 16, 13)?;
        a.lsl_imm64(16, 16, 2)?;
        a.add_reg64(16, 12, 16)?;
        a.load_fp32(1, 16, 0)?;
        a.load_fp32(2, 9, 0)?;
        a.fmul_s(3, 1, 2)?;
        a.fadd_s(0, 0, 3)?;
        a.add_imm64(9, 9, 4)?;
        a.add_imm64(8, 8, 1)?;
        a.b(column_loop)?;
        a.bind(column_done)?;
        if slots.bias_fp32.is_some() {
            a.load_fp32(4, 19, 0)?;
            a.fadd_s(0, 0, 4)?;
            a.add_imm64(19, 19, 4)?;
        }
        a.store_fp32(0, 4, 0)?;
        a.add_reg64(2, 2, 21)?;
        a.add_reg64(3, 3, 22)?;
        a.add_imm64(4, 4, 4)?;
        a.add_imm64(7, 7, 1)?;
        a.b(row_loop)?;
        a.bind(row_done)?;
        a.lsr_imm64(20, 20, 6)?;
        a.lsl_imm64(20, 20, 6)?;
        let flush_loop = a.label();
        let flush_done = a.label();
        a.bind(flush_loop)?;
        a.cmp_reg64(20, 4)?;
        a.b_cond(Condition::Cs, flush_done)?;
        a.dc_cvac(20)?;
        a.add_imm64(20, 20, 64)?;
        a.b(flush_loop)?;
        a.bind(flush_done)?;
        a.dsb_sy();
        a.exit_runtime_pointer(0)?;
        a.bind(decode_table)?;
        for exponent in 0..=u8::MAX {
            for code in 0_u8..16 {
                a.emit_word(source_mxfp4_bits(exponent, code)?);
            }
        }
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

/// Read a source-proved token ID, select one row from a BF16 matrix, and
/// decode that row to FP32 in the original element order. The active bound
/// may be smaller than the physical checkpoint matrix row count.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16EmbeddingGather {
    pub physical_rows: u64,
    pub active_rows: u64,
    pub columns: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16EmbeddingGatherSlots {
    pub token_u64: TensorSlot,
    pub matrix_bf16: TensorSlot,
    pub output_fp32: TensorSlot,
}

/// Decode a source `Weights::decode_into` BF16 vector into caller-owned
/// FP32 output. The same primitive serves normalization, bias, and rotary
/// tables once the source Dtype arm and tensor address have been certified.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16VectorDecode {
    pub elements: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16VectorDecodeSlots {
    pub input_bf16: TensorSlot,
    pub output_fp32: TensorSlot,
}

/// In-place FP32 rotary operation over a BF16 lookup table. The table has
/// four BF16 values per half-width column, while the source consumes offsets
/// zero (cosine), one (negative sine), and two (sine) in that order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16Rotary {
    pub positions: u64,
    pub heads: u64,
    pub head_width: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeBf16RotarySlots {
    pub position_u64: TensorSlot,
    pub heads_fp32: TensorSlot,
    pub table_bf16: TensorSlot,
}

/// FP32 RMS normalization in source iteration order. The device first
/// accumulates separate squares, then checks every scaled product before
/// committing output. This preserves the source's unchanged-output result
/// for invalid values.
#[derive(Copy, Clone, Debug, PartialEq)]
pub(crate) struct NativeFp32RmsNorm {
    pub elements: u64,
    pub epsilon: f32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeFp32RmsNormSlots {
    pub input_fp32: TensorSlot,
    pub weight_fp32: Option<TensorSlot>,
    pub output_fp32: TensorSlot,
}

/// Append one FP32 key/value token to two distinct BF16 cache arrays.
/// Conversion follows Bfloat16::from_f32, including ties-to-even rounding,
/// exponent rejection, and signed-zero underflow. The source updates len
/// after both arrays have received the token.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeSplitBf16KvAppend {
    pub capacity_tokens: u64,
    pub heads: u64,
    pub head_width: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeSplitBf16KvAppendSlots {
    pub visible_len_u64: TensorSlot,
    pub key_input_fp32: TensorSlot,
    pub value_input_fp32: TensorSlot,
    pub keys_bf16: TensorSlot,
    pub values_bf16: TensorSlot,
}

impl NativeSplitBf16KvAppend {
    pub fn new(
        capacity_tokens: u64,
        heads: u64,
        head_width: u64,
    ) -> Result<Self, String> {
        if capacity_tokens == 0 || heads == 0 || head_width == 0 {
            return Err(String::from(
                "split BF16 KV append requires positive shape",
            ));
        }
        let components = heads
            .checked_mul(head_width)
            .ok_or("split BF16 KV token width overflows")?;
        capacity_tokens
            .checked_mul(components)
            .and_then(|n| n.checked_mul(2))
            .ok_or("split BF16 KV cache extent overflows")?;
        components
            .checked_mul(4)
            .ok_or("split BF16 KV input extent overflows")?;
        Ok(Self {
            capacity_tokens,
            heads,
            head_width,
        })
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeSplitBf16KvAppendSlots,
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        let invalid = a.label();
        self.emit_slot_component_into(&mut a, slots, invalid)?;
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }

    /// Append one key/value pair inside a larger marked-stage task. The
    /// caller binds `invalid` after all components and owns final return.
    pub(crate) fn emit_slot_component_into(
        &self,
        a: &mut RngdAssembler,
        slots: NativeSplitBf16KvAppendSlots,
        invalid: Label,
    ) -> Result<(), String> {
        let checked =
            Self::new(self.capacity_tokens, self.heads, self.head_width)?;
        let components = checked.heads * checked.head_width;
        let token_bytes = components * 2;
        let spans = [
            (slots.visible_len_u64, 8),
            (slots.key_input_fp32, components * 4),
            (slots.value_input_fp32, components * 4),
            (slots.keys_bf16, checked.capacity_tokens * token_bytes),
            (slots.values_bf16, checked.capacity_tokens * token_bytes),
        ];
        for (slice, bytes) in spans {
            slice.check(bytes)?;
        }
        for left in 0..spans.len() {
            for right in left + 1..spans.len() {
                let (a, a_bytes) = spans[left];
                let (b, b_bytes) = spans[right];
                if a.table_slot == b.table_slot
                    && a.offset
                        < b.offset
                            .checked_add(b_bytes)
                            .ok_or("split BF16 KV stage span overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("split BF16 KV stage span overflows")?
                {
                    return Err(String::from(
                        "split BF16 KV stage slices overlap",
                    ));
                }
            }
        }
        for (register, slice) in [
            (1_u8, slots.visible_len_u64),
            (2, slots.key_input_fp32),
            (3, slots.value_input_fp32),
            (4, slots.keys_bf16),
            (5, slots.values_bf16),
        ] {
            a.stage_hbm_slot(register, 0, slice.table_slot, 18)?;
            if slice.offset != 0 {
                a.mov_imm64(19, slice.offset)?;
                a.add_reg64(register, register, 19)?;
            }
        }
        a.load(Width::Dword, 6, 1, 0)?;
        a.mov_imm64(7, checked.capacity_tokens)?;
        a.cmp_reg64(6, 7)?;
        a.b_cond(Condition::Cs, invalid)?;
        a.mov_imm64(8, components)?;
        a.mov_imm64(14, token_bytes)?;
        a.mul_reg64(14, 6, 14)?;
        a.add_reg64(4, 4, 14)?;
        a.add_reg64(5, 5, 14)?;
        a.mov_imm64(21, 0x7fff)?;
        a.mov_imm64(22, 0x7f80)?;
        a.mov_imm64(23, 0x8000)?;
        a.mov_imm64(24, 0x7f80_0000)?;
        a.mov_imm64(25, 0xffff)?;
        a.mov_reg64(10, 2)?;
        a.mov_reg64(11, 3)?;
        a.mov_imm64(9, 0)?;
        let conversion = a.label();
        let scan = a.label();
        let scan_done = a.label();
        a.bind(scan)?;
        a.cmp_reg64(9, 8)?;
        a.b_cond(Condition::Cs, scan_done)?;
        a.load(Width::Word, 15, 10, 0)?;
        a.bl(conversion)?;
        a.load(Width::Word, 15, 11, 0)?;
        a.bl(conversion)?;
        a.add_imm64(10, 10, 4)?;
        a.add_imm64(11, 11, 4)?;
        a.add_imm64(9, 9, 1)?;
        a.b(scan)?;
        a.bind(scan_done)?;
        a.mov_reg64(26, 4)?;
        a.mov_reg64(27, 5)?;
        a.mov_reg64(10, 2)?;
        a.mov_imm64(9, 0)?;
        let write_keys = a.label();
        let keys_done = a.label();
        a.bind(write_keys)?;
        a.cmp_reg64(9, 8)?;
        a.b_cond(Condition::Cs, keys_done)?;
        a.load(Width::Word, 15, 10, 0)?;
        a.bl(conversion)?;
        a.store(Width::Half, 15, 4, 0)?;
        a.add_imm64(10, 10, 4)?;
        a.add_imm64(4, 4, 2)?;
        a.add_imm64(9, 9, 1)?;
        a.b(write_keys)?;
        a.bind(keys_done)?;
        a.mov_reg64(11, 3)?;
        a.mov_imm64(9, 0)?;
        let write_values = a.label();
        let values_done = a.label();
        a.bind(write_values)?;
        a.cmp_reg64(9, 8)?;
        a.b_cond(Condition::Cs, values_done)?;
        a.load(Width::Word, 15, 11, 0)?;
        a.bl(conversion)?;
        a.store(Width::Half, 15, 5, 0)?;
        a.add_imm64(11, 11, 4)?;
        a.add_imm64(5, 5, 2)?;
        a.add_imm64(9, 9, 1)?;
        a.b(write_values)?;
        a.bind(values_done)?;
        a.add_imm64(6, 6, 1)?;
        a.store(Width::Dword, 6, 1, 0)?;
        for (start, end) in [(26_u8, 4_u8), (27, 5)] {
            a.lsr_imm64(20, start, 6)?;
            a.lsl_imm64(20, 20, 6)?;
            let flush = a.label();
            let flushed = a.label();
            a.bind(flush)?;
            a.cmp_reg64(20, end)?;
            a.b_cond(Condition::Cs, flushed)?;
            a.dc_cvac(20)?;
            a.add_imm64(20, 20, 64)?;
            a.b(flush)?;
            a.bind(flushed)?;
        }
        a.dc_cvac(1)?;
        a.dsb_sy();
        let done = a.label();
        a.b(done)?;
        let nonzero = a.label();
        a.bind(conversion)?;
        a.and_reg64(17, 15, 24)?;
        a.cmp_reg64(17, 24)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.lsr_imm64(16, 15, 16)?;
        a.mov_imm64(17, 1)?;
        a.and_reg64(16, 16, 17)?;
        a.add_reg64(15, 15, 21)?;
        a.add_reg64(15, 15, 16)?;
        a.lsr_imm64(15, 15, 16)?;
        a.and_reg64(15, 15, 25)?;
        a.and_reg64(17, 15, 22)?;
        a.cmp_reg64(17, 22)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.cmp_imm64(17, 0)?;
        a.b_cond(Condition::Ne, nonzero)?;
        a.and_reg64(15, 15, 23)?;
        a.bind(nonzero)?;
        a.ret(30)?;
        a.bind(done)?;
        Ok(())
    }
}

impl NativeFp32RmsNorm {
    pub fn new(elements: u64, epsilon: f32) -> Result<Self, String> {
        if elements == 0
            || !epsilon.is_finite()
            || epsilon <= 0.0
            || !(elements as f32).is_finite()
        {
            return Err(String::from(
                "FP32 RMS requires positive finite width and epsilon",
            ));
        }
        elements
            .checked_mul(4)
            .ok_or("FP32 RMS vector extent overflows")?;
        Ok(Self { elements, epsilon })
    }

    pub fn emit_component_into(
        &self,
        slots: NativeFp32RmsNormSlots,
        a: &mut RngdAssembler,
        invalid: Label,
    ) -> Result<(), String> {
        let checked = Self::new(self.elements, self.epsilon)?;
        let bytes = checked.elements * 4;
        let mut spans =
            vec![(slots.input_fp32, bytes), (slots.output_fp32, bytes)];
        if let Some(weight) = slots.weight_fp32 {
            spans.push((weight, bytes));
        }
        for &(slice, len) in &spans {
            slice.check(len)?;
        }
        for left in 0..spans.len() {
            for right in left + 1..spans.len() {
                let (a, a_bytes) = spans[left];
                let (b, b_bytes) = spans[right];
                if a.table_slot == b.table_slot
                    && a.offset
                        < b.offset
                            .checked_add(b_bytes)
                            .ok_or("FP32 RMS stage span overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("FP32 RMS stage span overflows")?
                {
                    return Err(String::from("FP32 RMS stage slices overlap"));
                }
            }
        }
        for (register, slice) in [
            (1_u8, Some(slots.input_fp32)),
            (2, slots.weight_fp32),
            (3, Some(slots.output_fp32)),
        ] {
            if let Some(slice) = slice {
                a.stage_hbm_slot(register, 0, slice.table_slot, 18)?;
                if slice.offset != 0 {
                    a.mov_imm64(19, slice.offset)?;
                    a.add_reg64(register, register, 19)?;
                }
            }
        }
        a.fpcr_ieee_nearest();
        a.mov_imm64(4, checked.elements)?;
        a.mov_imm64(9, 0x7f80_0000)?;
        a.fmov_s_from_w(0, 31)?;
        a.mov_reg64(6, 1)?;
        a.mov_imm64(5, 0)?;
        let sum_loop = a.label();
        let sum_done = a.label();
        a.bind(sum_loop)?;
        a.cmp_reg64(5, 4)?;
        a.b_cond(Condition::Cs, sum_done)?;
        a.load_fp32(1, 6, 0)?;
        a.fmov_w_from_s(10, 1)?;
        a.and_reg64(11, 10, 9)?;
        a.cmp_reg64(11, 9)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.fmul_s(2, 1, 1)?;
        a.fadd_s(0, 0, 2)?;
        a.add_imm64(6, 6, 4)?;
        a.add_imm64(5, 5, 1)?;
        a.b(sum_loop)?;
        a.bind(sum_done)?;
        a.mov_imm64(10, (checked.elements as f32).to_bits() as u64)?;
        a.fmov_s_from_w(3, 10)?;
        a.mov_imm64(10, checked.epsilon.to_bits() as u64)?;
        a.fmov_s_from_w(4, 10)?;
        a.mov_imm64(10, 1.0_f32.to_bits() as u64)?;
        a.fmov_s_from_w(5, 10)?;
        a.fdiv_s(3, 0, 3)?;
        a.fadd_s(3, 3, 4)?;
        emit_portable_sqrt_positive_f32(a, 3, 4)?;
        a.fmov_w_from_s(10, 4)?;
        a.and_reg64(11, 10, 9)?;
        a.cmp_reg64(11, 9)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.fmov_s_from_w(7, 31)?;
        a.fcmp_s(4, 7)?;
        a.b_cond(Condition::Vs, invalid)?;
        a.b_cond(Condition::Ls, invalid)?;
        a.fdiv_s(5, 5, 4)?;
        a.mov_reg64(6, 1)?;
        if slots.weight_fp32.is_some() {
            a.mov_reg64(7, 2)?;
        }
        a.mov_imm64(5, 0)?;
        let check_loop = a.label();
        let check_done = a.label();
        a.bind(check_loop)?;
        a.cmp_reg64(5, 4)?;
        a.b_cond(Condition::Cs, check_done)?;
        a.load_fp32(1, 6, 0)?;
        a.fmul_s(2, 1, 5)?;
        if slots.weight_fp32.is_some() {
            a.load_fp32(6, 7, 0)?;
            a.fmul_s(2, 2, 6)?;
            a.add_imm64(7, 7, 4)?;
        }
        a.fmov_w_from_s(10, 2)?;
        a.and_reg64(11, 10, 9)?;
        a.cmp_reg64(11, 9)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.add_imm64(6, 6, 4)?;
        a.add_imm64(5, 5, 1)?;
        a.b(check_loop)?;
        a.bind(check_done)?;
        a.mov_reg64(6, 1)?;
        if slots.weight_fp32.is_some() {
            a.mov_reg64(7, 2)?;
        }
        a.mov_reg64(8, 3)?;
        a.mov_reg64(20, 3)?;
        a.mov_imm64(5, 0)?;
        let store_loop = a.label();
        let store_done = a.label();
        a.bind(store_loop)?;
        a.cmp_reg64(5, 4)?;
        a.b_cond(Condition::Cs, store_done)?;
        a.load_fp32(1, 6, 0)?;
        a.fmul_s(2, 1, 5)?;
        if slots.weight_fp32.is_some() {
            a.load_fp32(6, 7, 0)?;
            a.fmul_s(2, 2, 6)?;
            a.add_imm64(7, 7, 4)?;
        }
        a.store_fp32(2, 8, 0)?;
        a.add_imm64(6, 6, 4)?;
        a.add_imm64(8, 8, 4)?;
        a.add_imm64(5, 5, 1)?;
        a.b(store_loop)?;
        a.bind(store_done)?;
        a.lsr_imm64(20, 20, 6)?;
        a.lsl_imm64(20, 20, 6)?;
        let flush = a.label();
        let flushed = a.label();
        a.bind(flush)?;
        a.cmp_reg64(20, 8)?;
        a.b_cond(Condition::Cs, flushed)?;
        a.dc_cvac(20)?;
        a.add_imm64(20, 20, 64)?;
        a.b(flush)?;
        a.bind(flushed)?;
        a.dsb_sy();
        Ok(())
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeFp32RmsNormSlots,
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        let invalid = a.label();
        self.emit_component_into(slots, &mut a, invalid)?;
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

/// The portable source's positive-input square root keeps its F64 seed and
/// each Newton operation separate before one final F32 rounding. RMS enters
/// with epsilon > 0, so its square-root input is positive or +infinity.
fn emit_portable_sqrt_positive_f32(
    a: &mut RngdAssembler,
    source: u8,
    destination: u8,
) -> Result<(), String> {
    use wasm_direct_core::math::consts::{
        ELEMENTARY_SQRT_SEED, ELEMENTARY_SQRT_STEPS, F64_HALF,
    };
    a.fcvt_d_from_s(6, source)?;
    a.fmov_x_from_d(10, 6)?;
    a.lsr_imm64(10, 10, 1)?;
    a.mov_imm64(11, ELEMENTARY_SQRT_SEED)?;
    a.add_reg64(10, 10, 11)?;
    a.fmov_d_from_x(7, 10)?;
    a.fmov_d_bits(8, 10, F64_HALF.to_bits())?;
    for _ in 0..ELEMENTARY_SQRT_STEPS {
        a.fdiv_d(9, 6, 7)?;
        a.fadd_d(9, 7, 9)?;
        a.fmul_d(7, 8, 9)?;
    }
    a.fcvt_s_from_d(destination, 7)?;
    Ok(())
}

impl NativeBf16Rotary {
    pub fn new(
        positions: u64,
        heads: u64,
        head_width: u64,
    ) -> Result<Self, String> {
        if positions == 0
            || heads == 0
            || head_width == 0
            || head_width % 2 != 0
        {
            return Err(String::from(
                "BF16 rotary requires positive positions, heads, and even width",
            ));
        }
        let half = head_width / 2;
        positions
            .checked_mul(half)
            .and_then(|v| v.checked_mul(8))
            .ok_or("BF16 rotary table extent overflows")?;
        heads
            .checked_mul(head_width)
            .and_then(|v| v.checked_mul(4))
            .ok_or("BF16 rotary head extent overflows")?;
        Ok(Self {
            positions,
            heads,
            head_width,
        })
    }

    pub fn emit_component_into(
        &self,
        slots: NativeBf16RotarySlots,
        a: &mut RngdAssembler,
        invalid: Label,
    ) -> Result<(), String> {
        let checked = Self::new(self.positions, self.heads, self.head_width)?;
        let half = checked.head_width / 2;
        let row_bytes = half * 8;
        let heads_bytes = checked.heads * checked.head_width * 4;
        let spans = [
            (slots.position_u64, 8),
            (slots.heads_fp32, heads_bytes),
            (slots.table_bf16, checked.positions * row_bytes),
        ];
        for (slice, bytes) in spans {
            slice.check(bytes)?;
        }
        for left in 0..spans.len() {
            for right in left + 1..spans.len() {
                let (a, a_bytes) = spans[left];
                let (b, b_bytes) = spans[right];
                if a.table_slot == b.table_slot
                    && a.offset
                        < b.offset
                            .checked_add(b_bytes)
                            .ok_or("BF16 rotary stage span overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("BF16 rotary stage span overflows")?
                {
                    return Err(String::from(
                        "BF16 rotary stage slices overlap",
                    ));
                }
            }
        }
        for (register, slice) in [
            (1_u8, slots.position_u64),
            (2, slots.heads_fp32),
            (3, slots.table_bf16),
        ] {
            a.stage_hbm_slot(register, 0, slice.table_slot, 17)?;
            if slice.offset != 0 {
                a.mov_imm64(18, slice.offset)?;
                a.add_reg64(register, register, 18)?;
            }
        }
        a.fpcr_ieee_nearest();
        a.load(Width::Dword, 4, 1, 0)?;
        a.mov_imm64(5, checked.positions)?;
        a.cmp_reg64(4, 5)?;
        a.b_cond(Condition::Cs, invalid)?;
        a.mov_imm64(6, row_bytes)?;
        a.mul_reg64(16, 4, 6)?;
        a.add_reg64(7, 3, 16)?;
        a.mov_reg64(20, 2)?;
        a.mov_imm64(8, checked.heads)?;
        a.mov_imm64(9, 0)?;
        a.mov_imm64(10, half)?;
        a.mov_imm64(15, checked.head_width * 4)?;
        a.mov_imm64(19, half * 4)?;
        let head_loop = a.label();
        let head_done = a.label();
        let column_loop = a.label();
        let column_done = a.label();
        a.bind(head_loop)?;
        a.cmp_reg64(9, 8)?;
        a.b_cond(Condition::Cs, head_done)?;
        a.mov_reg64(12, 2)?;
        a.add_reg64(13, 2, 19)?;
        a.mov_reg64(14, 7)?;
        a.mov_imm64(11, 0)?;
        a.bind(column_loop)?;
        a.cmp_reg64(11, 10)?;
        a.b_cond(Condition::Cs, column_done)?;
        a.load_fp32(0, 12, 0)?;
        a.load_fp32(1, 13, 0)?;
        for (fp, offset) in [(2_u8, 0_u32), (3, 2), (4, 4)] {
            a.load(Width::Half, 16, 14, offset)?;
            a.lsl_imm64(16, 16, 16)?;
            a.fmov_s_from_w(fp, 16)?;
        }
        a.fmul_s(5, 0, 2)?;
        a.fmul_s(6, 1, 3)?;
        a.fadd_s(5, 5, 6)?;
        a.fmul_s(6, 0, 4)?;
        a.fmul_s(7, 1, 2)?;
        a.fadd_s(6, 6, 7)?;
        a.store_fp32(5, 12, 0)?;
        a.store_fp32(6, 13, 0)?;
        a.add_imm64(12, 12, 4)?;
        a.add_imm64(13, 13, 4)?;
        a.add_imm64(14, 14, 8)?;
        a.add_imm64(11, 11, 1)?;
        a.b(column_loop)?;
        a.bind(column_done)?;
        a.add_reg64(2, 2, 15)?;
        a.add_imm64(9, 9, 1)?;
        a.b(head_loop)?;
        a.bind(head_done)?;
        a.lsr_imm64(20, 20, 6)?;
        a.lsl_imm64(20, 20, 6)?;
        let flush = a.label();
        let flushed = a.label();
        a.bind(flush)?;
        a.cmp_reg64(20, 2)?;
        a.b_cond(Condition::Cs, flushed)?;
        a.dc_cvac(20)?;
        a.add_imm64(20, 20, 64)?;
        a.b(flush)?;
        a.bind(flushed)?;
        a.dsb_sy();
        Ok(())
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeBf16RotarySlots,
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        let invalid = a.label();
        self.emit_component_into(slots, &mut a, invalid)?;
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

impl NativeBf16VectorDecode {
    pub fn new(elements: u64) -> Result<Self, String> {
        if elements == 0 {
            return Err(String::from("BF16 vector decode needs elements"));
        }
        elements
            .checked_mul(4)
            .ok_or("BF16 vector output byte count overflows")?;
        Ok(Self { elements })
    }

    pub fn emit_component_into(
        &self,
        slots: NativeBf16VectorDecodeSlots,
        a: &mut RngdAssembler,
    ) -> Result<(), String> {
        let checked = Self::new(self.elements)?;
        let spans = [
            (slots.input_bf16, checked.elements * 2),
            (slots.output_fp32, checked.elements * 4),
        ];
        for (slice, bytes) in spans {
            slice.check(bytes)?;
        }
        let (input, input_bytes) = spans[0];
        let (output, output_bytes) = spans[1];
        if input.table_slot == output.table_slot
            && input.offset
                < output
                    .offset
                    .checked_add(output_bytes)
                    .ok_or("BF16 vector stage output slice overflows")?
            && output.offset
                < input
                    .offset
                    .checked_add(input_bytes)
                    .ok_or("BF16 vector stage input slice overflows")?
        {
            return Err(String::from("BF16 vector stage slices overlap"));
        }
        for (register, slice) in
            [(1_u8, slots.input_bf16), (2, slots.output_fp32)]
        {
            a.stage_hbm_slot(register, 0, slice.table_slot, 10)?;
            if slice.offset != 0 {
                a.mov_imm64(10, slice.offset)?;
                a.add_reg64(register, register, 10)?;
            }
        }
        a.mov_reg64(5, 2)?;
        a.mov_imm64(3, checked.elements)?;
        a.mov_imm64(4, 0)?;
        let loop_start = a.label();
        let loop_done = a.label();
        a.bind(loop_start)?;
        a.cmp_reg64(4, 3)?;
        a.b_cond(Condition::Cs, loop_done)?;
        a.load(Width::Half, 6, 1, 0)?;
        a.lsl_imm64(6, 6, 16)?;
        a.store(Width::Word, 6, 2, 0)?;
        a.add_imm64(1, 1, 2)?;
        a.add_imm64(2, 2, 4)?;
        a.add_imm64(4, 4, 1)?;
        a.b(loop_start)?;
        a.bind(loop_done)?;
        a.lsr_imm64(5, 5, 6)?;
        a.lsl_imm64(5, 5, 6)?;
        let flush_start = a.label();
        let flush_done = a.label();
        a.bind(flush_start)?;
        a.cmp_reg64(5, 2)?;
        a.b_cond(Condition::Cs, flush_done)?;
        a.dc_cvac(5)?;
        a.add_imm64(5, 5, 64)?;
        a.b(flush_start)?;
        a.bind(flush_done)?;
        a.dsb_sy();
        Ok(())
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeBf16VectorDecodeSlots,
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        self.emit_component_into(slots, &mut a)?;
        a.exit_runtime_pointer(0)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

/// The source's invalid-logit branch determines which FP32 values are
/// accepted. Both variants select the earliest index on equal values.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum ArgmaxInvalidValuePolicy {
    RejectNonFinite,
    RejectNaN,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeFp32Argmax {
    pub count: u64,
    pub invalid_value_policy: ArgmaxInvalidValuePolicy,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeFp32ArgmaxSlots {
    pub logits_fp32: TensorSlot,
    pub selected_token_u64: TensorSlot,
}

/// Exact source Option<usize> result: tag at +0, token index at +8.
/// A nonfinite logit writes (0,0); all finite logits write (1,index).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeOptionFp32Argmax {
    pub count: u64,
    pub invalid_value_policy: ArgmaxInvalidValuePolicy,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeOptionFp32ArgmaxSlots {
    pub logits_fp32: TensorSlot,
    pub live_length_u64: TensorSlot,
    pub option_pair_u64: TensorSlot,
}

fn emit_argmax_value_guard(
    a: &mut RngdAssembler,
    bits: u8,
    policy: ArgmaxInvalidValuePolicy,
    invalid: Label,
) -> Result<(), String> {
    a.lsr_imm64(10, bits, 23)?;
    a.and_reg64(10, 10, 8)?;
    a.cmp_reg64(10, 8)?;
    match policy {
        ArgmaxInvalidValuePolicy::RejectNonFinite => {
            a.b_cond(Condition::Eq, invalid)?
        }
        ArgmaxInvalidValuePolicy::RejectNaN => {
            let accepted = a.label();
            a.b_cond(Condition::Ne, accepted)?;
            a.and_reg64(10, bits, 12)?;
            a.cmp_imm64(10, 0)?;
            a.b_cond(Condition::Ne, invalid)?;
            a.bind(accepted)?;
        }
    }
    Ok(())
}

impl NativeFp32Argmax {
    pub fn new(
        count: u64,
        invalid_value_policy: ArgmaxInvalidValuePolicy,
    ) -> Result<Self, String> {
        if count == 0 {
            return Err(String::from("FP32 argmax needs positive logits"));
        }
        count
            .checked_mul(4)
            .ok_or("FP32 argmax logits byte count overflows")?;
        Ok(Self {
            count,
            invalid_value_policy,
        })
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeFp32ArgmaxSlots,
    ) -> Result<NativeDeviceTask, String> {
        let checked = Self::new(self.count, self.invalid_value_policy)?;
        slots.logits_fp32.check(checked.count * 4)?;
        slots.selected_token_u64.check(8)?;
        if slots.logits_fp32.table_slot == slots.selected_token_u64.table_slot
            && slots.logits_fp32.offset
                < slots
                    .selected_token_u64
                    .offset
                    .checked_add(8)
                    .ok_or("FP32 argmax output offset overflows")?
            && slots.selected_token_u64.offset
                < slots
                    .logits_fp32
                    .offset
                    .checked_add(checked.count * 4)
                    .ok_or("FP32 argmax logits offset overflows")?
        {
            return Err(String::from("FP32 argmax stage slices overlap"));
        }
        let mut a = RngdAssembler::new();
        for (register, slice) in
            [(1_u8, slots.logits_fp32), (2, slots.selected_token_u64)]
        {
            a.stage_hbm_slot(register, 0, slice.table_slot, 10)?;
            if slice.offset != 0 {
                a.mov_imm64(10, slice.offset)?;
                a.add_reg64(register, register, 10)?;
            }
        }
        a.mov_imm64(3, checked.count)?;
        a.mov_imm64(8, 255)?;
        a.mov_imm64(12, 0x7f_ffff)?;
        a.load_fp32(0, 1, 0)?;
        a.fmov_w_from_s(6, 0)?;
        let invalid = a.label();
        emit_argmax_value_guard(
            &mut a,
            6,
            checked.invalid_value_policy,
            invalid,
        )?;
        a.mov_imm64(4, 1)?;
        a.mov_imm64(5, 0)?;
        a.add_imm64(1, 1, 4)?;
        let loop_start = a.label();
        let loop_done = a.label();
        let keep_best = a.label();
        a.bind(loop_start)?;
        a.cmp_reg64(4, 3)?;
        a.b_cond(Condition::Cs, loop_done)?;
        a.load_fp32(0, 1, 0)?;
        a.fmov_w_from_s(7, 0)?;
        emit_argmax_value_guard(
            &mut a,
            7,
            checked.invalid_value_policy,
            invalid,
        )?;
        a.fmov_s_from_w(1, 6)?;
        a.fcmp_s(0, 1)?;
        a.b_cond(Condition::Le, keep_best)?;
        a.mov_reg64(6, 7)?;
        a.mov_reg64(5, 4)?;
        a.bind(keep_best)?;
        a.add_imm64(1, 1, 4)?;
        a.add_imm64(4, 4, 1)?;
        a.b(loop_start)?;
        a.bind(loop_done)?;
        a.store(Width::Dword, 5, 2, 0)?;
        a.dc_cvac(2)?;
        a.dsb_sy();
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

impl NativeOptionFp32Argmax {
    pub fn new(count: u64) -> Result<Self, String> {
        Self::with_policy(count, ArgmaxInvalidValuePolicy::RejectNonFinite)
    }

    pub(crate) fn with_policy(
        count: u64,
        invalid_value_policy: ArgmaxInvalidValuePolicy,
    ) -> Result<Self, String> {
        NativeFp32Argmax::new(count, invalid_value_policy)?;
        Ok(Self {
            count,
            invalid_value_policy,
        })
    }

    /// Continue the source Option selector inside the enclosing marked
    /// function. The caller owns the shared failure exit and final return.
    pub fn emit_component_into(
        &self,
        slots: NativeOptionFp32ArgmaxSlots,
        a: &mut RngdAssembler,
        invalid: Label,
    ) -> Result<(), String> {
        let count =
            Self::with_policy(self.count, self.invalid_value_policy)?.count;
        let spans = [
            (slots.logits_fp32, count * 4),
            (slots.live_length_u64, 8),
            (slots.option_pair_u64, 16),
        ];
        for (slice, bytes) in spans {
            slice.check(bytes)?;
        }
        for left in 0..spans.len() {
            for right in left + 1..spans.len() {
                let (a, a_bytes) = spans[left];
                let (b, b_bytes) = spans[right];
                if a.table_slot == b.table_slot
                    && a.offset
                        < b.offset
                            .checked_add(b_bytes)
                            .ok_or("Option argmax source span overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("Option argmax source span overflows")?
                {
                    return Err(String::from(
                        "Option argmax stage slices overlap",
                    ));
                }
            }
        }
        for (target, slice) in [
            (1_u8, slots.logits_fp32),
            (2, slots.live_length_u64),
            (3, slots.option_pair_u64),
        ] {
            a.stage_hbm_slot(target, 0, slice.table_slot, 10)?;
            if slice.offset != 0 {
                a.mov_imm64(10, slice.offset)?;
                a.add_reg64(target, target, 10)?;
            }
        }
        a.mov_imm64(4, count)?;
        a.load(Width::Dword, 5, 2, 0)?;
        a.cmp_reg64(5, 4)?;
        a.b_cond(Condition::Cc, invalid)?;
        a.mov_imm64(5, 1)?; // next source index
        a.mov_imm64(6, 0)?; // first value is the selected value
        a.mov_imm64(8, 255)?;
        a.mov_imm64(12, 0x7f_ffff)?;
        let loop_start = a.label();
        let loop_done = a.label();
        let nonfinite = a.label();
        let keep = a.label();
        let commit = a.label();
        a.load_fp32(1, 1, 0)?;
        a.fmov_w_from_s(7, 1)?;
        emit_argmax_value_guard(a, 7, self.invalid_value_policy, nonfinite)?;
        a.add_imm64(1, 1, 4)?;
        a.bind(loop_start)?;
        a.cmp_reg64(5, 4)?;
        a.b_cond(Condition::Cs, loop_done)?;
        a.load_fp32(0, 1, 0)?;
        a.fmov_w_from_s(7, 0)?;
        emit_argmax_value_guard(a, 7, self.invalid_value_policy, nonfinite)?;
        a.fcmp_s(0, 1)?;
        a.b_cond(Condition::Le, keep)?;
        a.fmov_s_from_w(1, 7)?;
        a.mov_reg64(6, 5)?;
        a.bind(keep)?;
        a.add_imm64(1, 1, 4)?;
        a.add_imm64(5, 5, 1)?;
        a.b(loop_start)?;
        a.bind(loop_done)?;
        a.mov_imm64(9, 1)?;
        a.b(commit)?;
        a.bind(nonfinite)?;
        a.mov_imm64(9, 0)?;
        a.mov_imm64(6, 0)?;
        a.bind(commit)?;
        a.store(Width::Dword, 9, 3, 0)?;
        a.store(Width::Dword, 6, 3, 8)?;
        a.dc_cvac(3)?;
        a.add_imm64(10, 3, 8)?;
        a.dc_cvac(10)?;
        a.dsb_sy();
        Ok(())
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeOptionFp32ArgmaxSlots,
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        let invalid = a.label();
        self.emit_component_into(slots, &mut a, invalid)?;
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

impl NativeBf16EmbeddingGather {
    pub fn new(
        physical_rows: u64,
        active_rows: u64,
        columns: u64,
    ) -> Result<Self, String> {
        if physical_rows == 0
            || active_rows == 0
            || columns == 0
            || active_rows > physical_rows
        {
            return Err(String::from(
                "BF16 embedding gather needs positive columns and an active row bound inside the physical matrix",
            ));
        }
        physical_rows
            .checked_mul(columns)
            .and_then(|value| value.checked_mul(2))
            .ok_or("BF16 embedding matrix byte count overflows")?;
        columns
            .checked_mul(4)
            .ok_or("BF16 embedding output byte count overflows")?;
        Ok(Self {
            physical_rows,
            active_rows,
            columns,
        })
    }

    pub fn emit_component_into(
        &self,
        slots: NativeBf16EmbeddingGatherSlots,
        a: &mut RngdAssembler,
        invalid: Label,
    ) -> Result<(), String> {
        let checked =
            Self::new(self.physical_rows, self.active_rows, self.columns)?;
        let spans = [
            (slots.token_u64, 8),
            (
                slots.matrix_bf16,
                checked.physical_rows * checked.columns * 2,
            ),
            (slots.output_fp32, checked.columns * 4),
        ];
        for (slice, bytes) in spans {
            slice.check(bytes)?;
        }
        for left in 0..spans.len() {
            for right in left + 1..spans.len() {
                let (a, a_bytes) = spans[left];
                let (b, b_bytes) = spans[right];
                if a.table_slot == b.table_slot
                    && a.offset
                        < b.offset
                            .checked_add(b_bytes)
                            .ok_or("BF16 embedding stage slice overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("BF16 embedding stage slice overflows")?
                {
                    return Err(String::from(
                        "BF16 embedding stage slices overlap",
                    ));
                }
            }
        }
        for (register, slice) in [
            (1_u8, slots.token_u64),
            (2, slots.matrix_bf16),
            (3, slots.output_fp32),
        ] {
            a.stage_hbm_slot(register, 0, slice.table_slot, 10)?;
            if slice.offset != 0 {
                a.mov_imm64(10, slice.offset)?;
                a.add_reg64(register, register, 10)?;
            }
        }
        a.load(Width::Dword, 4, 1, 0)?;
        a.mov_imm64(5, checked.active_rows)?;
        a.cmp_reg64(4, 5)?;
        a.b_cond(Condition::Cs, invalid)?;
        a.mov_imm64(6, checked.columns * 2)?;
        a.mul_reg64(7, 4, 6)?;
        a.add_reg64(2, 2, 7)?;
        a.mov_imm64(8, checked.columns)?;
        a.mov_imm64(9, 0)?;
        a.mov_reg64(11, 3)?;
        let loop_start = a.label();
        let loop_done = a.label();
        a.bind(loop_start)?;
        a.cmp_reg64(9, 8)?;
        a.b_cond(Condition::Cs, loop_done)?;
        a.load(Width::Half, 10, 2, 0)?;
        a.lsl_imm64(10, 10, 16)?;
        a.store(Width::Word, 10, 3, 0)?;
        a.add_imm64(2, 2, 2)?;
        a.add_imm64(3, 3, 4)?;
        a.add_imm64(9, 9, 1)?;
        a.b(loop_start)?;
        a.bind(loop_done)?;
        a.lsr_imm64(11, 11, 6)?;
        a.lsl_imm64(11, 11, 6)?;
        let flush_start = a.label();
        let flush_done = a.label();
        a.bind(flush_start)?;
        a.cmp_reg64(11, 3)?;
        a.b_cond(Condition::Cs, flush_done)?;
        a.dc_cvac(11)?;
        a.add_imm64(11, 11, 64)?;
        a.b(flush_start)?;
        a.bind(flush_done)?;
        a.dsb_sy();
        Ok(())
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeBf16EmbeddingGatherSlots,
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        let invalid = a.label();
        self.emit_component_into(slots, &mut a, invalid)?;
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

impl NativeExactSerialBf16Gemv {
    pub fn new(rows: u64, columns: u64) -> Result<Self, String> {
        if rows == 0 || columns == 0 {
            return Err(String::from(
                "serial BF16 GEMV needs positive dimensions",
            ));
        }
        rows.checked_mul(columns)
            .and_then(|n| n.checked_mul(2))
            .ok_or("serial BF16 matrix byte size overflows")?;
        columns
            .checked_mul(4)
            .ok_or("serial BF16 input byte size overflows")?;
        rows.checked_mul(4)
            .ok_or("serial BF16 output byte size overflows")?;
        Ok(Self { rows, columns })
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeExactSerialBf16GemvSlots,
    ) -> Result<NativeDeviceTask, String> {
        let self_checked = Self::new(self.rows, self.columns)?;
        let spans = [
            (slots.input_fp32, self_checked.columns * 4),
            (
                slots.weights_bf16,
                self_checked.rows * self_checked.columns * 2,
            ),
            (slots.output_fp32, self_checked.rows * 4),
        ];
        for (slice, bytes) in spans {
            slice.check(bytes)?;
        }
        for left in 0..spans.len() {
            for right in left + 1..spans.len() {
                let (a, a_bytes) = spans[left];
                let (b, b_bytes) = spans[right];
                if a.table_slot == b.table_slot
                    && a.offset
                        < b.offset
                            .checked_add(b_bytes)
                            .ok_or("serial BF16 stage slice overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("serial BF16 stage slice overflows")?
                {
                    return Err(String::from(
                        "serial BF16 stage slices overlap",
                    ));
                }
            }
        }
        let mut a = RngdAssembler::new();
        for (register, slice) in [
            (1_u8, slots.input_fp32),
            (8, slots.weights_bf16),
            (9, slots.output_fp32),
        ] {
            a.stage_hbm_slot(register, 0, slice.table_slot, 10)?;
            if slice.offset != 0 {
                a.mov_imm64(15, slice.offset)?;
                a.add_reg64(register, register, 15)?;
            }
        }
        a.fpcr_ieee_nearest();
        a.mov_imm64(4, self.rows)?;
        a.mov_imm64(5, self.columns)?;
        a.mov_imm64(6, 0)?;
        a.mov_reg64(14, 9)?;
        let row_loop = a.label();
        let row_done = a.label();
        let column_loop = a.label();
        let column_done = a.label();
        a.bind(row_loop)?;
        a.cmp_reg64(6, 4)?;
        a.b_cond(Condition::Cs, row_done)?;
        a.mov_reg64(7, 1)?;
        a.mov_imm64(13, 0)?;
        a.fmov_s_from_w(0, 31)?;
        a.bind(column_loop)?;
        a.cmp_reg64(13, 5)?;
        a.b_cond(Condition::Cs, column_done)?;
        a.load(Width::Half, 11, 8, 0)?;
        a.lsl_imm64(12, 11, 16)?;
        a.fmov_s_from_w(1, 12)?;
        a.load_fp32(2, 7, 0)?;
        a.fmul_s(3, 1, 2)?;
        a.fadd_s(0, 0, 3)?;
        a.add_imm64(8, 8, 2)?;
        a.add_imm64(7, 7, 4)?;
        a.add_imm64(13, 13, 1)?;
        a.b(column_loop)?;
        a.bind(column_done)?;
        a.store_fp32(0, 9, 0)?;
        a.add_imm64(9, 9, 4)?;
        a.add_imm64(6, 6, 1)?;
        a.b(row_loop)?;
        a.bind(row_done)?;
        a.lsr_imm64(14, 14, 6)?;
        a.lsl_imm64(14, 14, 6)?;
        let flush_loop = a.label();
        let flush_done = a.label();
        a.bind(flush_loop)?;
        a.cmp_reg64(14, 9)?;
        a.b_cond(Condition::Cs, flush_done)?;
        a.dc_cvac(14)?;
        a.add_imm64(14, 14, 64)?;
        a.b(flush_loop)?;
        a.bind(flush_done)?;
        a.dsb_sy();
        a.exit_runtime_pointer(0)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

/// One 128-row, two-Time-group BF16 GEMV tensor schedule. The 64 physical
/// slices execute one output row per group, and each 16-column reduction
/// step consumes one 32-byte BF16 flit. Wider outputs repeat this schedule.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeGroupedBf16Gemv {
    /// Logical columns in the PolyASM/checkpoint matrix.
    pub input_columns: u64,
    /// Physical DPE columns after 256-byte packet padding.
    pub padded_columns: u64,
    pub column_packets: u16,
    pub reduction_flits: u16,
    pub logical_input_bytes: u64,
    pub input_bytes: u64,
    pub weight_bytes: u64,
    pub output_packet_bytes: u64,
    pub dense_output_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeGroupedBf16GemvConfiguration {
    pub main_sfr: MainSfrImage,
    pub trf_sfr: [u8; 256],
    /// Input broadcast, matrix distribution, and FP32 packet readback.
    pub dma: [DirectDmaDescriptor; 3],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct NativeGroupedBf16GemvSlots {
    pub input: TensorSlot,
    pub weights: TensorSlot,
    pub output_packets: TensorSlot,
}

impl NativeGroupedBf16GemvSlots {
    pub fn new(
        geometry: NativeGroupedBf16Gemv,
        input: TensorSlot,
        weights: TensorSlot,
        output_packets: TensorSlot,
    ) -> Result<Self, String> {
        let slices = [
            (input, geometry.input_bytes),
            (weights, geometry.weight_bytes),
            (output_packets, geometry.output_packet_bytes),
        ];
        for (slice, len) in slices {
            slice.check(len)?;
        }
        for a in 0..slices.len() {
            for b in a + 1..slices.len() {
                let (left, left_bytes) = slices[a];
                let (right, right_bytes) = slices[b];
                if left.table_slot == right.table_slot
                    && left.offset < right.offset + right_bytes
                    && right.offset < left.offset + left_bytes
                {
                    return Err(String::from(
                        "grouped GEMV stage tensor slices overlap",
                    ));
                }
            }
        }
        Ok(Self {
            input,
            weights,
            output_packets,
        })
    }
}

impl NativeGroupedBf16Gemv {
    pub const BF16_PER_FLIT: u64 = 16;
    pub const BF16_PER_PACKET: u64 = Self::BF16_PER_FLIT;
    pub const OUTPUT_ROWS: u64 = 128;
    pub const PHYSICAL_SLICES: u64 = 64;
    pub const TIME_GROUPS: u64 = 2;

    pub fn new(input_columns: u64) -> Result<Self, String> {
        if input_columns == 0 {
            return Err(String::from(
                "grouped BF16 GEMV requires a positive column count",
            ));
        }
        let packets = input_columns
            .checked_add(Self::BF16_PER_PACKET - 1)
            .ok_or("grouped GEMV padded column count overflows")?
            / Self::BF16_PER_PACKET;
        let padded_columns = packets
            .checked_mul(Self::BF16_PER_PACKET)
            .ok_or("grouped GEMV padded column count overflows")?;
        let flits = padded_columns / Self::BF16_PER_FLIT;
        let column_packets = u16::try_from(packets)
            .map_err(|_| "grouped GEMV packet axis exceeds hardware field")?;
        let reduction_flits = u16::try_from(flits).map_err(
            |_| "grouped GEMV reduction axis exceeds hardware field",
        )?;
        let _ = u16::try_from(
            flits
                .checked_mul(8)
                .ok_or("grouped GEMV TRF limit overflows")?,
        )
        .map_err(|_| "grouped GEMV TRF limit exceeds hardware field")?;
        let logical_input_bytes = input_columns
            .checked_mul(2)
            .ok_or("grouped GEMV logical input byte count overflows")?;
        let input_bytes = padded_columns
            .checked_mul(2)
            .ok_or("grouped GEMV input byte count overflows")?;
        let weight_bytes = input_bytes
            .checked_mul(Self::OUTPUT_ROWS)
            .ok_or("grouped GEMV weight byte count overflows")?;
        let _ = i32::try_from(input_bytes)
            .map_err(|_| "grouped GEMV row stride exceeds DMA field")?;
        let group_bytes = input_bytes
            .checked_mul(Self::PHYSICAL_SLICES)
            .ok_or("grouped GEMV group byte count overflows")?;
        let _ = i32::try_from(group_bytes)
            .map_err(|_| "grouped GEMV group stride exceeds DMA field")?;
        Ok(Self {
            input_columns,
            padded_columns,
            column_packets,
            reduction_flits,
            logical_input_bytes,
            input_bytes,
            weight_bytes,
            output_packet_bytes: Self::OUTPUT_ROWS * 32,
            dense_output_bytes: Self::OUTPUT_ROWS * 4,
        })
    }

    pub(crate) fn pad_input(&self, logical: &[u8]) -> Result<Vec<u8>, String> {
        if u64::try_from(logical.len()).ok() != Some(self.logical_input_bytes) {
            return Err(String::from(
                "grouped GEMV input has another logical BF16 length",
            ));
        }
        let mut padded = vec![
            0_u8;
            usize::try_from(self.input_bytes).map_err(
                |_| "grouped GEMV input exceeds host width"
            )?
        ];
        padded[..logical.len()].copy_from_slice(logical);
        Ok(padded)
    }

    /// Fill one physical 128-row panel from row-major BF16 checkpoint data.
    /// Missing rows and rightmost packet lanes receive exact BF16 zero bits.
    pub(crate) fn pack_weight_rows(
        &self,
        logical: &[u8],
        rows: u64,
    ) -> Result<Vec<u8>, String> {
        if rows == 0
            || rows > Self::OUTPUT_ROWS
            || u64::try_from(logical.len()).ok()
                != rows.checked_mul(self.logical_input_bytes)
        {
            return Err(String::from(
                "grouped GEMV panel has another logical row count",
            ));
        }
        let mut packed = vec![
            0_u8;
            usize::try_from(self.weight_bytes).map_err(
                |_| "grouped GEMV panel exceeds host width"
            )?
        ];
        let logical_stride = usize::try_from(self.logical_input_bytes)
            .map_err(|_| "grouped GEMV logical row exceeds host width")?;
        let physical_stride = usize::try_from(self.input_bytes)
            .map_err(|_| "grouped GEMV physical row exceeds host width")?;
        for row in 0..usize::try_from(rows)
            .map_err(|_| "grouped GEMV row count exceeds host width")?
        {
            let input =
                &logical[row * logical_stride..(row + 1) * logical_stride];
            let output = &mut packed
                [row * physical_stride..row * physical_stride + logical_stride];
            output.copy_from_slice(input);
        }
        Ok(packed)
    }

    pub fn configuration(
        &self,
        input: u64,
        weights: u64,
        output: u64,
    ) -> Result<NativeGroupedBf16GemvConfiguration, String> {
        let spans = [
            (input, self.input_bytes),
            (weights, self.weight_bytes),
            (output, self.output_packet_bytes),
        ];
        for (base, len) in spans {
            if base % 32 != 0
                || base.checked_add(len).is_none_or(|end| end > (1_u64 << 40))
            {
                return Err(format!(
                    "grouped GEMV HBM span {base:#x}+{len} leaves aligned 40-bit space"
                ));
            }
        }
        for a in 0..spans.len() {
            for b in a + 1..spans.len() {
                if spans[a].0 < spans[b].0 + spans[b].1
                    && spans[b].0 < spans[a].0 + spans[a].1
                {
                    return Err(String::from(
                        "grouped GEMV tensor HBM spans overlap",
                    ));
                }
            }
        }
        let row_stride = i32::try_from(self.input_bytes)
            .map_err(|_| "grouped GEMV row stride exceeds i32")?;
        let group_stride = i32::try_from(
            self.input_bytes
                .checked_mul(Self::PHYSICAL_SLICES)
                .ok_or("grouped GEMV group byte count overflows")?,
        )
        .map_err(|_| "grouped GEMV group stride exceeds i32")?;
        let packet_bytes = (Self::BF16_PER_PACKET * 2) as i32;
        let limits = [1, 64, 2, self.column_packets, 1, 1, 1, 1];
        let input_dma = DirectDmaDescriptor {
            source_base: input,
            destination_base: 0x1000_0000,
            source_limits: limits,
            source_strides: [packet_bytes, 0, 0, packet_bytes, 0, 0, 0, 0],
            destination_limits: limits,
            destination_strides: [
                packet_bytes,
                0x400000,
                row_stride,
                packet_bytes,
                0,
                0,
                0,
                0,
            ],
        };
        let weight_dma = DirectDmaDescriptor {
            source_base: weights,
            destination_base: 0x1001_0000,
            source_limits: limits,
            source_strides: [
                packet_bytes,
                row_stride,
                group_stride,
                packet_bytes,
                0,
                0,
                0,
                0,
            ],
            destination_limits: limits,
            destination_strides: [
                packet_bytes,
                0x400000,
                row_stride,
                packet_bytes,
                0,
                0,
                0,
                0,
            ],
        };
        let output_limits = [1, 64, 2, 1, 1, 1, 1, 1];
        let output_dma = DirectDmaDescriptor {
            source_base: 0x1002_0000,
            destination_base: output,
            source_limits: output_limits,
            source_strides: [32, 0x400000, 32, 0, 0, 0, 0, 0],
            destination_limits: output_limits,
            destination_strides: [32, 32, 2048, 0, 0, 0, 0, 0],
        };
        let mut sfr = MainSfrImage::zeroed();
        sfr.set_u32(0x0c, 0x80)?;
        for i in 0..8 {
            sfr.set_u8(0x10 + i, 0xff)?;
        }
        sfr.set_u8(0x1a, 1)?;
        sfr.set_u8(0x1c, 32)?;
        for i in 0..8 {
            sfr.set_u16(
                0x20 + 2 * i,
                if i == 0 {
                    2
                } else if i == 1 {
                    self.reduction_flits
                } else {
                    1
                },
            )?;
        }
        sfr.set_i32(0x30, row_stride)?;
        sfr.set_i32(0x34, 32)?;
        sfr.set_u32(0x50, u32::from(self.reduction_flits) * 2)?;
        sfr.set_u16(0x54, 8)?;
        sfr.set_u8(0x59, Self::PHYSICAL_SLICES.ilog2() as u8)?;
        sfr.set_u8(0x5c, 1)?;
        sfr.set_u8(0x80, 9)?;
        for (i, v) in [2, 0, 8, 1, 1, 1, 0, 3].into_iter().enumerate() {
            sfr.set_u8(0x90 + i, v)?;
        }
        for i in 0..8 {
            sfr.set_u16(
                0xa0 + 2 * i,
                if i == 0 {
                    2
                } else if i == 1 {
                    self.reduction_flits
                } else {
                    1
                },
            )?;
        }
        sfr.set_i32(0xb4, 16)?;
        sfr.set_u16(0xd0, 1)?;
        sfr.set_u32(0xe0, 0x1002_0000 | u32::from(self.reduction_flits))?;
        for (i, v) in
            [0, 4, 4, 1, 0, 0, 0, 0, 3, 4, 0, 1].into_iter().enumerate()
        {
            sfr.set_u8(0xe8 + i, v)?;
        }
        sfr.set_u16(0x10a, 2)?;
        sfr.set_u16(0x10c, 0x1010)?;
        for i in 0..8 {
            sfr.set_u16(0x110 + 2 * i, if i == 0 { 2 } else { 1 })?;
        }
        sfr.set_i32(0x120, 32)?;
        for i in 0..32 {
            sfr.set_u8(0x140 + i, 0xff)?;
        }

        let mut trf = [0_u8; 256];
        fn put16(bytes: &mut [u8], at: usize, value: u16) {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        let trf_rows = u16::try_from(u64::from(self.reduction_flits) * 8)
            .map_err(|_| "grouped GEMV TRF axis exceeds u16")?;
        put16(&mut trf, 0x10, trf_rows);
        for i in 0..7 {
            put16(&mut trf, 0x12 + 2 * i, 1);
        }
        trf[0x20] = 8;
        put16(&mut trf, 0x40, u16::from(self.reduction_flits) * 2);
        put16(&mut trf, 0x44, trf_rows);
        trf[0x49] = Self::PHYSICAL_SLICES.ilog2() as u8;
        trf[0x4c] = 1;
        trf[0x70] = 16;
        let write_rows = u64::from(self.reduction_flits) * Self::TIME_GROUPS;
        let write_geometry = 0x0010_0100_0000_0004_u64 | (write_rows << 28);
        trf[0x80..0x88].copy_from_slice(&write_geometry.to_le_bytes());
        Ok(NativeGroupedBf16GemvConfiguration {
            main_sfr: sfr,
            trf_sfr: trf,
            dma: [input_dma, weight_dma, output_dma],
        })
    }

    /// Narrow the contraction result in the Commit Adapter. The 32-byte DMA
    /// packet stride carries the first BF16 value at the same row address.
    pub fn configuration_bf16(
        &self,
        input: u64,
        weights: u64,
        output: u64,
    ) -> Result<NativeGroupedBf16GemvConfiguration, String> {
        let mut configuration = self.configuration(input, weights, output)?;
        let input_bytes = configuration.main_sfr.bytes()[0x10c];
        configuration.main_sfr.set_u8(0x100, 1)?;
        configuration.main_sfr.set_u8(0x10d, input_bytes / 2)?;
        Ok(configuration)
    }

    /// Emit the two-group Tensor/DPE sequence with HBM addresses supplied by
    /// the stage launch table. Source arithmetic and per-port binding remain
    /// separate admission obligations for the enclosing model graph.
    pub fn emit_slot_bound_task(
        &self,
        slots: NativeGroupedBf16GemvSlots,
    ) -> Result<NativeDeviceTask, String> {
        let slots = NativeGroupedBf16GemvSlots::new(
            *self,
            slots.input,
            slots.weights,
            slots.output_packets,
        )?;
        let template =
            self.configuration(0x1000, 0x1_0000_0000, 0x3_0000_0000)?;
        let mut a = RngdAssembler::new();
        let entry = a.label();
        a.b(entry)?;
        let descriptor_labels = template
            .dma
            .iter()
            .map(|descriptor| a.append_data_aligned(&descriptor.encode(), 256))
            .collect::<Result<Vec<_>, _>>()?;
        let main_sfr = a.append_data_aligned(template.main_sfr.bytes(), 16)?;
        let trf_sfr = a.append_data_aligned(&template.trf_sfr, 64)?;
        let fill_sfr = a.append_data_aligned(&sram_page_table(), 64)?;
        a.bind(entry)?;

        fn tensor_address(
            a: &mut RngdAssembler,
            register: u8,
            slice: TensorSlot,
        ) -> Result<(), String> {
            a.stage_hbm_slot(register, 0, slice.table_slot, 17)?;
            if slice.offset != 0 {
                a.mov_imm64(16, slice.offset)?;
                a.add_reg64(register, register, 16)?;
            }
            Ok(())
        }
        tensor_address(&mut a, 20, slots.input)?;
        tensor_address(&mut a, 21, slots.weights)?;
        tensor_address(&mut a, 22, slots.output_packets)?;
        for (label, pointer, offset) in [
            (descriptor_labels[0], 20_u8, 16_u32),
            (descriptor_labels[1], 21_u8, 16_u32),
            (descriptor_labels[2], 22_u8, 24_u32),
        ] {
            a.adr(16, label)?;
            a.store(Width::Dword, pointer, 16, offset)?;
            a.dc_cvac(16)?;
        }
        a.dsb_sy();
        for (reg, label) in [(23_u8, main_sfr), (28, trf_sfr), (29, fill_sfr)] {
            a.adr(reg, label)?;
        }
        let invalid_sfr = a.label();
        a.mov_imm64(24, 0xff_ffff)?;
        for reg in [23_u8, 28, 29] {
            a.cmp_reg64(reg, 24)?;
            a.b_cond(Condition::Hi, invalid_sfr)?;
        }
        a.mov_imm64(24, 0xff_0200_1000_0000)?;
        a.orr_reg64(4, 29, 24)?;
        for index in 0..4_u8 {
            a.add_imm64(5 + index, 28, u16::from(index) * 64)?;
            a.mov_imm64(
                24,
                0xff_0100_0800_0000 + u64::from(index) * 0x40_0000_0000,
            )?;
            a.orr_reg64(5 + index, 5 + index, 24)?;
        }
        a.mov_imm64(24, 0xff_1000_2c00_0000)?;
        a.orr_reg64(9, 23, 24)?;
        for (reg, label) in [25_u8, 26, 27]
            .into_iter()
            .zip(descriptor_labels.iter().copied())
        {
            a.adr(reg, label)?;
        }
        a.begin_tuc_queue(11, 12, 13, 16)?;
        let imm = TucOperand::Immediate;
        let empty = [imm(0); 4];
        let op4 = TucCommand::registers(4, [0; 4], false)?;
        let dma = TucCommand::dma_w([0, 1, 2, 3])?;
        let wait_dma = TucCommand::wait(false, 1, 0);
        let dma_args = |reg| {
            [
                TucOperand::Register(reg),
                imm(0xffff_ffff),
                imm(0xffff_ffff),
                imm(0xffff_ffff),
            ]
        };
        let commands = [
            (
                TucCommand::imm_to_sfr(0, 1)?,
                [imm(0x0000_0001_00ff_0030), imm(0), imm(0), imm(0)],
            ),
            (op4, [TucOperand::Register(4), imm(0), imm(0), imm(0)]),
            (
                TucCommand::imm_to_sfr(0, 128)?,
                [imm(0x0000_0001_00ff_0200), imm(0), imm(0), imm(0)],
            ),
            (dma, dma_args(25)),
            (wait_dma, empty),
            (op4, [TucOperand::Register(5), imm(0), imm(0), imm(0)]),
            (op4, [TucOperand::Register(6), imm(0), imm(0), imm(0)]),
            (op4, [TucOperand::Register(7), imm(0), imm(0), imm(0)]),
            (op4, [TucOperand::Register(8), imm(0), imm(0), imm(0)]),
            (TucCommand::execute(true, 0, 0x141), empty),
            (TucCommand::wait(true, 0, 0), empty),
            (op4, [TucOperand::Register(9), imm(0), imm(0), imm(0)]),
            (dma, dma_args(26)),
            (wait_dma, empty),
            (TucCommand::execute(false, 0, 0x27), empty),
            (TucCommand::wait(false, 0, 0), empty),
            (dma, dma_args(27)),
            (wait_dma, empty),
        ];
        a.submit_tuc_batch(&commands, 11, [12, 13, 14, 15])?;
        a.drain_tuc_queue(11, 12, 13, 15)?;
        // Native Commit writes one FP32 scalar in each 32-byte packet.
        // Compact the 128 results in place on the device ARM core.
        for row in 0..Self::OUTPUT_ROWS {
            a.load(
                Width::Word,
                16,
                22,
                u32::try_from(row * 32).map_err(
                    |_| "grouped output packet offset exceeds AArch64",
                )?,
            )?;
            a.store(
                Width::Word,
                16,
                22,
                u32::try_from(row * 4).map_err(
                    |_| "grouped dense output offset exceeds AArch64",
                )?,
            )?;
        }
        a.exit_runtime_pointer(0)?;
        a.bind(invalid_sfr)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

impl NativeBf16DotTile {
    pub const INPUT_BYTES: u64 = 32;
    pub const OUTPUT_BYTES: u64 = 32;
    pub const PACKED_WEIGHT_BYTES: u64 = 2048;

    pub fn new(
        input_address: u64,
        packed_weight_address: u64,
        output_address: u64,
    ) -> Result<Self, String> {
        let spans = [
            (input_address, Self::INPUT_BYTES),
            (packed_weight_address, Self::PACKED_WEIGHT_BYTES),
            (output_address, Self::OUTPUT_BYTES),
        ];
        for (address, bytes) in spans {
            if address & 31 != 0
                || address
                    .checked_add(bytes)
                    .is_none_or(|end| end > (1_u64 << 40))
            {
                return Err(format!(
                    "BF16 dot HBM span {address:#x}+{bytes} exceeds aligned device space"
                ));
            }
        }
        for left in 0..spans.len() {
            for right in left + 1..spans.len() {
                let a = spans[left];
                let b = spans[right];
                if a.0 < b.0 + b.1 && b.0 < a.0 + a.1 {
                    return Err(String::from(
                        "BF16 dot input, packed weight, and output HBM spans overlap",
                    ));
                }
            }
        }
        Ok(Self {
            input_address,
            packed_weight_address,
            output_address,
        })
    }

    /// Convert 8×16 row-major BF16 checkpoint bytes into the 64
    /// physical 32-byte slices. Even slices carry weights; odd slices are
    /// zero. The column permutation is the physical DPE feed order.
    pub fn pack_weights(logical: &[u8]) -> Result<[u8; 2048], String> {
        if logical.len() != 8 * 16 * 2 {
            return Err(String::from(
                "BF16 dot tile requires 8×16 logical BF16 values",
            ));
        }
        let mut packed = [0_u8; 2048];
        for slice in (0..64).step_by(2) {
            let row = (slice / 2) % 8;
            for physical in 0..16 {
                let column = physical / 2 + 8 * (physical % 2);
                let source = (row * 16 + column) * 2;
                let destination = slice * 32 + physical * 2;
                packed[destination..destination + 2]
                    .copy_from_slice(&logical[source..source + 2]);
            }
        }
        Ok(packed)
    }

    pub fn configuration(&self) -> Result<NativeBf16DotConfiguration, String> {
        let mut main_sfr = MainSfrImage::zeroed();
        main_sfr.set_u32(0x0c, 0x80)?;
        for index in 0..8 {
            main_sfr.set_u8(0x10 + index, 0xff)?;
        }
        main_sfr.set_u8(0x1c, 32)?;
        for index in 0..8 {
            main_sfr.set_u16(0x20 + index * 2, 1)?;
        }
        main_sfr.set_i32(0x30, 32)?;
        main_sfr.set_u32(0x50, 1)?;
        main_sfr.set_u16(0x54, 8)?;
        for (index, value) in [0, 6, 0, 0, 1, 0, 0, 0].into_iter().enumerate() {
            main_sfr.set_u8(0x58 + index, value)?;
        }
        main_sfr.set_u8(0x80, 9)?;
        for (index, value) in [2, 1, 8, 1, 1, 1, 0, 3].into_iter().enumerate() {
            main_sfr.set_u8(0x90 + index, value)?;
        }
        for index in 0..8 {
            main_sfr.set_u16(0xa0 + index * 2, 1)?;
        }
        main_sfr.set_i32(0xb0, 16)?;
        main_sfr.set_u32(0xe0, 0x1001_0001)?;
        for (index, value) in
            [0, 4, 4, 8, 0, 0, 0, 0, 3, 4, 0, 0].into_iter().enumerate()
        {
            main_sfr.set_u8(0xe8 + index, value)?;
        }
        main_sfr.set_u32(0x108, 0x1000)?;
        main_sfr.set_u8(0x10c, 32)?;
        main_sfr.set_u8(0x10d, 32)?;
        for index in 0..8 {
            main_sfr.set_u16(0x110 + index * 2, 1)?;
        }
        main_sfr.set_i32(0x120, 32)?;
        for index in 0..32 {
            main_sfr.set_u8(0x140 + index, 0xff)?;
        }

        let descriptor = |source_base,
                          destination_base,
                          count: u16,
                          source_outer: i32,
                          destination_outer: i32| {
            let mut limits = [1_u16; 8];
            limits[1] = count;
            let mut source_strides = [0_i32; 8];
            let mut destination_strides = [0_i32; 8];
            source_strides[0] = 32;
            destination_strides[0] = 32;
            source_strides[1] = source_outer;
            destination_strides[1] = destination_outer;
            DirectDmaDescriptor {
                source_base,
                destination_base,
                source_limits: limits,
                source_strides,
                destination_limits: limits,
                destination_strides,
            }
        };
        let dma = [
            descriptor(self.output_address, 0x1000_1000, 64, 0, 0x400000),
            descriptor(self.input_address, 0x1000_0000, 64, 0, 0x400000),
            descriptor(
                self.packed_weight_address,
                0x1000_0020,
                64,
                32,
                0x400000,
            ),
            descriptor(0x1000_1000, self.output_address, 1, 0, 0),
        ];
        let dma_command = TucCommand::dma_w([0, 1, 2, 3])?;
        let wait_dma = TucCommand::wait(false, 1, 0);
        let commands = [
            dma_command,
            wait_dma,
            dma_command,
            wait_dma,
            dma_command,
            wait_dma,
            TucCommand::registers(12, [9, 10, 11, 0], false)?,
            TucCommand::registers(4, [0, 0, 0, 0], false)?,
            TucCommand::execute(false, 0, 0x27),
            TucCommand::wait(false, 0, 0),
            dma_command,
            wait_dma,
        ];
        Ok(NativeBf16DotConfiguration {
            main_sfr,
            dma,
            commands,
            register_file_operands: [
                0x2000_0020,
                0x101_0604_0809,
                0x1_0001_8002_0000,
            ],
        })
    }

    /// Emit the independently encoded DPE route with all HBM tensor
    /// addresses loaded from the stage launch table. Embedded descriptors
    /// occupy aligned task data and receive runtime pointer relocation
    /// before their first TUC submission.
    pub fn emit_slot_bound_task(
        slots: NativeBf16DotSlots,
    ) -> Result<NativeDeviceTask, String> {
        let slots = NativeBf16DotSlots::new(
            slots.input,
            slots.packed_weights,
            slots.output,
        )?;
        let template = Self::new(0x1000, 0x2000, 0x3000)?.configuration()?;
        let mut assembler = RngdAssembler::new();
        let entry = assembler.label();
        assembler.b(entry)?;
        let mut descriptors = Vec::with_capacity(4);
        for descriptor in &template.dma {
            descriptors.push(
                assembler.append_data_aligned(&descriptor.encode(), 256)?,
            );
        }
        let main_sfr =
            assembler.append_data_aligned(template.main_sfr.bytes(), 16)?;
        assembler.bind(entry)?;

        // X0 is the stage pointer table; X18/X19 remain available to the
        // surrounding model task. X11 owns the TUC tail and X12..X15 the
        // queue writer. X16/X17 are relocation scratch registers.
        fn bind_tensor(
            assembler: &mut RngdAssembler,
            target: u8,
            tensor: TensorSlot,
        ) -> Result<(), String> {
            assembler.stage_hbm_slot(target, 0, tensor.table_slot, 17)?;
            if tensor.offset != 0 {
                assembler.mov_imm64(16, tensor.offset)?;
                assembler.add_reg64(target, target, 16)?;
            }
            Ok(())
        }
        bind_tensor(&mut assembler, 20, slots.input)?;
        bind_tensor(&mut assembler, 21, slots.packed_weights)?;
        bind_tensor(&mut assembler, 22, slots.output)?;
        for (descriptor, address_register, byte_offset) in [
            (descriptors[0], 22_u8, 16_u32),
            (descriptors[1], 20_u8, 16_u32),
            (descriptors[2], 21_u8, 16_u32),
            (descriptors[3], 22_u8, 24_u32),
        ] {
            assembler.adr(16, descriptor)?;
            assembler.store(Width::Dword, address_register, 16, byte_offset)?;
        }
        assembler.adr(23, main_sfr)?;
        let invalid_sfr_address = assembler.label();
        assembler.mov_imm64(24, 0xff_ffff)?;
        assembler.cmp_reg64(23, 24)?;
        assembler.b_cond(Condition::Hi, invalid_sfr_address)?;
        assembler.mov_imm64(24, (0xff_1000_u64 << 32) | (165_u64 << 24))?;
        assembler.add_reg64(24, 23, 24)?;

        assembler.begin_tuc_queue(11, 12, 13, 16)?;
        let queue_scratch = [12, 13, 14, 15];
        for (register, descriptor) in [25_u8, 26, 27, 28]
            .into_iter()
            .zip(descriptors.iter().copied())
        {
            assembler.adr(register, descriptor)?;
        }
        let imm = TucOperand::Immediate;
        let dma_operands = |address_register| {
            [
                TucOperand::Register(address_register),
                imm(0xffff_ffff),
                imm(0xffff_ffff),
                imm(0xffff_ffff),
            ]
        };
        let blank = [imm(0); 4];
        let commands = [
            (template.commands[0], dma_operands(25)),
            (template.commands[1], blank),
            (template.commands[2], dma_operands(26)),
            (template.commands[3], blank),
            (template.commands[4], dma_operands(27)),
            (template.commands[5], blank),
            (
                template.commands[6],
                [
                    imm(template.register_file_operands[0]),
                    imm(template.register_file_operands[1]),
                    imm(template.register_file_operands[2]),
                    imm(0),
                ],
            ),
            (template.commands[7], [TucOperand::Register(24); 4]),
            (template.commands[8], blank),
            (template.commands[9], blank),
            (template.commands[10], dma_operands(28)),
            (template.commands[11], blank),
        ];
        assembler.submit_tuc_batch(&commands, 11, queue_scratch)?;
        assembler.drain_tuc_queue(11, 12, 13, 15)?;
        assembler.exit_runtime_pointer(0)?;
        assembler.bind(invalid_sfr_address)?;
        assembler.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: assembler.finish()?,
            required_load_alignment: 256,
        })
    }
}
