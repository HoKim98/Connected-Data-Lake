//! Source-order split BF16 online attention inside one NPU task.

use super::{NativeDeviceTask, NativePortableExpRegisters, TensorSlot};
use crate::compiler::isa::{Condition, Label, RngdAssembler, Width};

mod separate;

impl NativeSplitBf16OnlineAttention {
    /// Leaf lowering for the source `attention_separate` and
    /// `scatter_key_value` records of each marked closure.
    pub fn source_leaf_lowering()
    -> Box<dyn crate::compiler::descriptor::LeafLowering> {
        Box::new(separate::SeparateAttentionLeaves)
    }
}

#[derive(Copy, Clone, Debug, PartialEq)]
pub struct NativeSplitBf16OnlineAttention {
    pub capacity_tokens: u64,
    pub key_heads: u64,
    pub head_width: u64,
    pub query_heads: u64,
    pub scale: f32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeSplitBf16OnlineAttentionSlots {
    pub visible_len_u64: TensorSlot,
    pub query_fp32: TensorSlot,
    pub keys_bf16: TensorSlot,
    pub values_bf16: TensorSlot,
    pub output_fp32: TensorSlot,
}

fn finite(
    a: &mut RngdAssembler,
    value: u8,
    invalid: Label,
) -> Result<(), String> {
    a.fmov_w_from_s(26, value)?;
    a.mov_imm64(15, 0x7f80_0000)?;
    a.and_reg64(26, 26, 15)?;
    a.cmp_reg64(26, 15)?;
    a.b_cond(Condition::Eq, invalid)
}

fn exp(a: &mut RngdAssembler, input: u8, output: u8) -> Result<(), String> {
    NativePortableExpRegisters {
        input_s: input,
        output_s: output,
        floating: [16, 17, 18, 19, 20, 21, 22],
        integer: [21, 22, 23],
    }
    .emit(a)
}

impl NativeSplitBf16OnlineAttention {
    /// Append the complete source attention calculation to its enclosing
    /// marked-function task. Every failure branches to the caller's shared
    /// source Option failure exit; successful control continues inline.
    pub fn emit_component(
        &self,
        slots: NativeSplitBf16OnlineAttentionSlots,
        a: &mut RngdAssembler,
        invalid: Label,
    ) -> Result<(), String> {
        if self.capacity_tokens == 0
            || self.key_heads == 0
            || self.head_width == 0
            || self.query_heads == 0
            || self.query_heads % self.key_heads != 0
            || !self.scale.is_finite()
            || self.scale <= 0.0
        {
            return Err(String::from(
                "split BF16 attention has invalid source geometry",
            ));
        }
        let group = self.query_heads / self.key_heads;
        let head_bf16_bytes = self
            .head_width
            .checked_mul(2)
            .ok_or("split BF16 attention head bytes overflow")?;
        let token_bf16_bytes = self
            .key_heads
            .checked_mul(head_bf16_bytes)
            .ok_or("split BF16 attention token bytes overflow")?;
        let cache_bytes = self
            .capacity_tokens
            .checked_mul(token_bf16_bytes)
            .ok_or("split BF16 attention cache bytes overflow")?;
        let head_fp32_bytes = self
            .head_width
            .checked_mul(4)
            .ok_or("split BF16 attention query head bytes overflow")?;
        let output_bytes = self
            .query_heads
            .checked_mul(head_fp32_bytes)
            .ok_or("split BF16 attention output bytes overflow")?;
        let spans = [
            (slots.visible_len_u64, 8),
            (slots.query_fp32, output_bytes),
            (slots.keys_bf16, cache_bytes),
            (slots.values_bf16, cache_bytes),
            (slots.output_fp32, output_bytes),
        ];
        for &(slice, bytes) in &spans {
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
                            .ok_or("attention stage span overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("attention stage span overflows")?
                {
                    return Err(String::from(
                        "split BF16 attention source allocations overlap",
                    ));
                }
            }
        }
        for (register, slice) in [
            (1_u8, slots.query_fp32),
            (2, slots.keys_bf16),
            (3, slots.values_bf16),
            (4, slots.output_fp32),
            (5, slots.visible_len_u64),
        ] {
            a.stage_hbm_slot(register, 0, slice.table_slot, 16)?;
            if slice.offset != 0 {
                a.mov_imm64(16, slice.offset)?;
                a.add_reg64(register, register, 16)?;
            }
        }
        let cleared = a.label();
        let clear = a.label();
        let head = a.label();
        let finished = a.label();
        let query_scan = a.label();
        let query_done = a.label();
        let token = a.label();
        let token_done = a.label();
        let score_column = a.label();
        let score_done = a.label();
        let prior_max = a.label();
        let next_max_done = a.label();
        let previous_done = a.label();
        let value_column = a.label();
        let value_done = a.label();
        let value_column_done = a.label();
        let output_column = a.label();
        let output_done = a.label();
        let flush = a.label();
        let flushed = a.label();

        a.fpcr_ieee_nearest();
        a.load(Width::Dword, 6, 5, 0)?;
        a.cmp_imm64(6, 0)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.mov_imm64(7, self.capacity_tokens)?;
        a.cmp_reg64(6, 7)?;
        a.b_cond(Condition::Hi, invalid)?;
        a.mov_imm64(7, self.key_heads)?;
        a.mov_imm64(8, self.head_width)?;
        a.mov_imm64(9, self.query_heads)?;
        a.mov_imm64(12, group)?;
        a.fmov_s_from_w(0, 31)?;
        a.mov_imm64(26, u64::from(self.scale.to_bits()))?;
        a.fmov_s_from_w(8, 26)?;
        a.mov_imm64(26, u64::from(1.0_f32.to_bits()))?;
        a.fmov_s_from_w(12, 26)?;

        // The source initializes every output head before checking queries.
        a.mov_reg64(25, 4)?;
        a.mov_imm64(14, 0)?;
        a.mov_imm64(15, self.query_heads * self.head_width)?;
        a.bind(clear)?;
        a.cmp_reg64(14, 15)?;
        a.b_cond(Condition::Cs, cleared)?;
        a.store_fp32(0, 25, 0)?;
        a.add_imm64(25, 25, 4)?;
        a.add_imm64(14, 14, 1)?;
        a.b(clear)?;
        a.bind(cleared)?;
        a.mov_imm64(10, 0)?;
        a.bind(head)?;
        a.cmp_reg64(10, 9)?;
        a.b_cond(Condition::Cs, finished)?;
        a.udiv_reg64(11, 10, 12)?;
        a.mov_imm64(15, head_fp32_bytes)?;
        a.mul_reg64(16, 10, 15)?;
        a.add_reg64(17, 1, 16)?;
        a.add_reg64(18, 4, 16)?;

        a.mov_reg64(27, 17)?;
        a.mov_imm64(14, 0)?;
        a.bind(query_scan)?;
        a.cmp_reg64(14, 8)?;
        a.b_cond(Condition::Cs, query_done)?;
        a.load_fp32(5, 27, 0)?;
        finite(a, 5, invalid)?;
        a.add_imm64(27, 27, 4)?;
        a.add_imm64(14, 14, 1)?;
        a.b(query_scan)?;
        a.bind(query_done)?;
        a.mov_imm64(24, 0)?;
        a.fmov_s_from_w(2, 31)?;
        a.mov_imm64(13, 0)?;
        a.bind(token)?;
        a.cmp_reg64(13, 6)?;
        a.b_cond(Condition::Cs, token_done)?;
        a.mov_imm64(15, token_bf16_bytes)?;
        a.mul_reg64(16, 13, 15)?;
        a.mov_imm64(15, head_bf16_bytes)?;
        a.mul_reg64(26, 11, 15)?;
        a.add_reg64(16, 16, 26)?;
        a.add_reg64(19, 2, 16)?;
        a.add_reg64(20, 3, 16)?;

        a.fmov_s_from_w(4, 31)?;
        a.mov_reg64(27, 17)?;
        a.mov_reg64(28, 19)?;
        a.mov_imm64(14, 0)?;
        a.bind(score_column)?;
        a.cmp_reg64(14, 8)?;
        a.b_cond(Condition::Cs, score_done)?;
        a.load_fp32(5, 27, 0)?;
        a.load(Width::Half, 26, 28, 0)?;
        a.lsl_imm64(26, 26, 16)?;
        a.fmov_s_from_w(6, 26)?;
        a.fmul_s(7, 5, 6)?;
        a.fadd_s(4, 4, 7)?;
        a.add_imm64(27, 27, 4)?;
        a.add_imm64(28, 28, 2)?;
        a.add_imm64(14, 14, 1)?;
        a.b(score_column)?;
        a.bind(score_done)?;
        a.fmul_s(4, 4, 8)?;
        finite(a, 4, invalid)?;
        a.cmp_imm64(24, 0)?;
        a.b_cond(Condition::Ne, prior_max)?;
        a.fmov_s(9, 4)?;
        a.b(next_max_done)?;
        a.bind(prior_max)?;
        a.fmax_s(9, 3, 4)?;
        a.bind(next_max_done)?;
        a.cmp_imm64(24, 0)?;
        a.b_cond(Condition::Eq, previous_done)?;
        a.fsub_s(0, 3, 9)?;
        exp(a, 0, 1)?;
        a.b(value_done)?;
        a.bind(previous_done)?;
        a.fmov_s_from_w(1, 31)?;
        a.bind(value_done)?;
        a.fsub_s(0, 4, 9)?;
        exp(a, 0, 11)?;
        finite(a, 1, invalid)?;
        finite(a, 11, invalid)?;
        a.fmov_s_from_w(0, 31)?;
        a.fcmp_s(1, 0)?;
        a.b_cond(Condition::Lt, invalid)?;
        a.fcmp_s(11, 0)?;
        a.b_cond(Condition::Lt, invalid)?;
        a.fmul_s(2, 2, 1)?;
        a.fadd_s(2, 2, 11)?;

        a.mov_reg64(27, 18)?;
        a.mov_reg64(28, 20)?;
        a.mov_imm64(14, 0)?;
        a.bind(value_column)?;
        a.cmp_reg64(14, 8)?;
        a.b_cond(Condition::Cs, value_column_done)?;
        a.load_fp32(5, 27, 0)?;
        a.load(Width::Half, 26, 28, 0)?;
        a.lsl_imm64(26, 26, 16)?;
        a.fmov_s_from_w(6, 26)?;
        a.fmul_s(5, 5, 1)?;
        a.fmul_s(6, 11, 6)?;
        a.fadd_s(5, 5, 6)?;
        a.store_fp32(5, 27, 0)?;
        finite(a, 5, invalid)?;
        a.add_imm64(27, 27, 4)?;
        a.add_imm64(28, 28, 2)?;
        a.add_imm64(14, 14, 1)?;
        a.b(value_column)?;
        a.bind(value_column_done)?;
        a.fmov_s(3, 9)?;
        a.mov_imm64(24, 1)?;
        a.add_imm64(13, 13, 1)?;
        a.b(token)?;

        a.bind(token_done)?;
        finite(a, 2, invalid)?;
        a.fmov_s_from_w(0, 31)?;
        a.fcmp_s(2, 0)?;
        a.b_cond(Condition::Le, invalid)?;
        a.fdiv_s(10, 12, 2)?;
        a.mov_reg64(27, 18)?;
        a.mov_imm64(14, 0)?;
        a.bind(output_column)?;
        a.cmp_reg64(14, 8)?;
        a.b_cond(Condition::Cs, output_done)?;
        a.load_fp32(5, 27, 0)?;
        a.fmul_s(5, 5, 10)?;
        a.store_fp32(5, 27, 0)?;
        finite(a, 5, invalid)?;
        a.add_imm64(27, 27, 4)?;
        a.add_imm64(14, 14, 1)?;
        a.b(output_column)?;
        a.bind(output_done)?;
        a.add_imm64(10, 10, 1)?;
        a.b(head)?;

        a.bind(finished)?;
        a.lsr_imm64(14, 4, 6)?;
        a.lsl_imm64(14, 14, 6)?;
        a.bind(flush)?;
        a.cmp_reg64(14, 25)?;
        a.b_cond(Condition::Cs, flushed)?;
        a.dc_cvac(14)?;
        a.add_imm64(14, 14, 64)?;
        a.b(flush)?;
        a.bind(flushed)?;
        a.dsb_sy();
        Ok(())
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeSplitBf16OnlineAttentionSlots,
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        let invalid = a.label();
        self.emit_component(slots, &mut a, invalid)?;
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}
