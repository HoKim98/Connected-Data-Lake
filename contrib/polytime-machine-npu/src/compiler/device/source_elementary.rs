//! Native scalar elementary math matching the hardware-neutral source.
//!
//! The emitted AArch64 runs inside the stage set task on the NPU. Its
//! reduction, eighteen-term series, and final FP32 rounding follow
//! Portable::exp.

use std::collections::BTreeSet;

use super::{NativeDeviceTask, TensorSlot};
use crate::compiler::isa::{Condition, Label, RngdAssembler};

/// Scratch registers owned by one inlined portable exponential. The caller
/// retains the result in `output_s`; every other listed register is clobbered.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativePortableExpRegisters {
    pub input_s: u8,
    pub output_s: u8,
    pub floating: [u8; 7],
    pub integer: [u8; 3],
}

impl NativePortableExpRegisters {
    pub fn emit(self, a: &mut RngdAssembler) -> Result<(), String> {
        if self.input_s >= 32
            || self.output_s >= 32
            || self.floating.iter().any(|register| *register >= 32)
            || self
                .integer
                .iter()
                .any(|register| *register == 0 || *register >= 31)
            || self.floating.iter().copied().collect::<BTreeSet<_>>().len()
                != self.floating.len()
            || self.integer.iter().copied().collect::<BTreeSet<_>>().len()
                != self.integer.len()
            || self.floating.contains(&self.input_s)
            || self.floating.contains(&self.output_s)
        {
            return Err(String::from(
                "portable exp task registers alias their source or scratch",
            ));
        }
        let [value, scaled, constant, term, sum, reduced, exponent_f] =
            self.floating;
        let [exponent, scratch, index] = self.integer;
        let nan = a.label();
        let infinity = a.label();
        let zero = a.label();
        let negative_round = a.label();
        let rounded = a.label();
        let series = a.label();
        let done = a.label();

        // Portable::exp promotes the exact FP32 input to FP64 first.
        a.fpcr_ieee_nearest();
        a.fcvt_d_from_s(value, self.input_s)?;
        a.fcmp_d(value, value)?;
        a.b_cond(Condition::Vs, nan)?;
        a.fmov_d_bits(constant, scratch, 90.0_f64.to_bits())?;
        a.fcmp_d(value, constant)?;
        a.b_cond(Condition::Gt, infinity)?;
        a.fmov_d_bits(constant, scratch, (-105.0_f64).to_bits())?;
        a.fcmp_d(value, constant)?;
        a.b_cond(Condition::Lt, zero)?;

        a.fmov_d_bits(constant, scratch, core::f64::consts::LOG2_E.to_bits())?;
        a.fmul_d(scaled, value, constant)?;
        a.fmov_d_bits(constant, scratch, 0.0_f64.to_bits())?;
        a.fcmp_d(scaled, constant)?;
        a.b_cond(Condition::Lt, negative_round)?;
        a.fmov_d_bits(constant, scratch, 0.5_f64.to_bits())?;
        a.fadd_d(scaled, scaled, constant)?;
        a.b(rounded)?;
        a.bind(negative_round)?;
        a.fmov_d_bits(constant, scratch, (-0.5_f64).to_bits())?;
        a.fadd_d(scaled, scaled, constant)?;
        a.bind(rounded)?;
        a.fcvtzs_x_from_d(exponent, scaled)?;
        a.scvtf_d_from_x(exponent_f, exponent)?;
        a.fmov_d_bits(constant, scratch, core::f64::consts::LN_2.to_bits())?;
        a.fmul_d(exponent_f, exponent_f, constant)?;
        a.fsub_d(reduced, value, exponent_f)?;

        a.fmov_d_bits(term, scratch, 1.0_f64.to_bits())?;
        a.fmov_d_bits(sum, scratch, 1.0_f64.to_bits())?;
        a.mov_imm64(index, 1)?;
        a.bind(series)?;
        a.scvtf_d_from_x(exponent_f, index)?;
        a.fdiv_d(constant, reduced, exponent_f)?;
        a.fmul_d(term, term, constant)?;
        a.fadd_d(sum, sum, term)?;
        a.add_imm64(index, index, 1)?;
        a.cmp_imm64(index, 19)?;
        a.b_cond(Condition::Lt, series)?;

        a.add_imm64(exponent, exponent, 1023)?;
        a.lsl_imm64(exponent, exponent, 52)?;
        a.fmov_d_from_x(exponent_f, exponent)?;
        a.fmul_d(sum, sum, exponent_f)?;
        a.fcvt_s_from_d(self.output_s, sum)?;
        a.b(done)?;

        a.bind(nan)?;
        a.fcvt_s_from_d(self.output_s, value)?;
        a.b(done)?;
        a.bind(infinity)?;
        a.mov_imm64(scratch, u64::from(f32::INFINITY.to_bits()))?;
        a.fmov_s_from_w(self.output_s, scratch)?;
        a.b(done)?;
        a.bind(zero)?;
        a.mov_imm64(scratch, 0)?;
        a.fmov_s_from_w(self.output_s, scratch)?;
        a.bind(done)?;
        Ok(())
    }
}

/// Source-order SwiGLU gate update using Portable::exp and an independent
/// second pass for BF16 activation. The count and both scratch windows must
/// be certified from the marked function before this task is admitted.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativePortableSiluMul {
    pub elements: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativePortableSiluMulSlots {
    pub gate_fp32: TensorSlot,
    pub up_fp32: TensorSlot,
}

impl NativePortableSiluMul {
    /// Append source-order SiLU and BF16 activation inside a marked task.
    pub fn emit_component(
        &self,
        slots: NativePortableSiluMulSlots,
        a: &mut RngdAssembler,
        invalid: Label,
    ) -> Result<(), String> {
        let bytes = self
            .elements
            .checked_mul(4)
            .ok_or("portable SiLU source extent overflows")?;
        if bytes == 0 {
            return Err(String::from(
                "portable SiLU needs positive source elements",
            ));
        }
        slots.gate_fp32.check(bytes)?;
        slots.up_fp32.check(bytes)?;
        if slots.gate_fp32.table_slot == slots.up_fp32.table_slot
            && slots.gate_fp32.offset
                < slots
                    .up_fp32
                    .offset
                    .checked_add(bytes)
                    .ok_or("SiLU up span overflows")?
            && slots.up_fp32.offset
                < slots
                    .gate_fp32
                    .offset
                    .checked_add(bytes)
                    .ok_or("SiLU gate span overflows")?
        {
            return Err(String::from(
                "portable SiLU source gate and up allocations overlap",
            ));
        }
        for (register, slice) in [(1_u8, slots.gate_fp32), (2, slots.up_fp32)] {
            a.stage_hbm_slot(register, 0, slice.table_slot, 15)?;
            if slice.offset != 0 {
                a.mov_imm64(15, slice.offset)?;
                a.add_reg64(register, register, 15)?;
            }
        }
        a.fpcr_ieee_nearest();
        a.mov_reg64(3, 1)?;
        a.mov_imm64(4, self.elements)?;
        a.mov_imm64(5, 0)?;
        a.fmov_s_from_w(11, 31)?;
        a.mov_imm64(13, u64::from(1.0_f32.to_bits()))?;
        a.fmov_s_from_w(10, 13)?;
        let update = a.label();
        let update_done = a.label();
        let nonnegative = a.label();
        let sigmoid_done = a.label();
        let activation = a.label();
        let activation_done = a.label();
        let rounded_normal = a.label();
        let flush = a.label();
        let flushed = a.label();
        a.bind(update)?;
        a.cmp_reg64(5, 4)?;
        a.b_cond(Condition::Cs, update_done)?;
        a.load_fp32(0, 1, 0)?;
        a.load_fp32(9, 2, 0)?;
        a.fmov_w_from_s(13, 0)?;
        a.fmov_s_from_w(12, 13)?;
        a.fcmp_s(0, 11)?;
        a.b_cond(Condition::Ge, nonnegative)?;
        NativePortableExpRegisters {
            input_s: 0,
            output_s: 1,
            floating: [2, 3, 4, 5, 6, 7, 8],
            integer: [20, 21, 22],
        }
        .emit(a)?;
        a.fadd_s(13, 10, 1)?;
        a.fdiv_s(14, 1, 13)?;
        a.b(sigmoid_done)?;
        a.bind(nonnegative)?;
        a.fmov_w_from_s(13, 0)?;
        a.mov_imm64(14, 0x8000_0000)?;
        a.eor_reg64(13, 13, 14)?;
        a.fmov_s_from_w(0, 13)?;
        NativePortableExpRegisters {
            input_s: 0,
            output_s: 1,
            floating: [2, 3, 4, 5, 6, 7, 8],
            integer: [20, 21, 22],
        }
        .emit(a)?;
        a.fadd_s(13, 10, 1)?;
        a.fdiv_s(14, 10, 13)?;
        a.bind(sigmoid_done)?;
        a.fmul_s(14, 12, 14)?;
        a.fmul_s(14, 14, 9)?;
        a.store_fp32(14, 1, 0)?;
        a.add_imm64(1, 1, 4)?;
        a.add_imm64(2, 2, 4)?;
        a.add_imm64(5, 5, 1)?;
        a.b(update)?;
        a.bind(update_done)?;

        // bf16_activation traverses the entire updated gate in a second
        // pass, rejecting each nonfinite before storing its rounded value.
        a.mov_reg64(1, 3)?;
        a.mov_imm64(5, 0)?;
        a.bind(activation)?;
        a.cmp_reg64(5, 4)?;
        a.b_cond(Condition::Cs, activation_done)?;
        a.load_fp32(0, 1, 0)?;
        a.fmov_w_from_s(13, 0)?;
        a.mov_imm64(14, 0x7f80_0000)?;
        a.and_reg64(15, 13, 14)?;
        a.cmp_reg64(15, 14)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.lsr_imm64(15, 13, 16)?;
        a.mov_imm64(16, 1)?;
        a.and_reg64(15, 15, 16)?;
        a.mov_imm64(16, 0x7fff)?;
        a.add_reg64(17, 13, 16)?;
        a.add_reg64(17, 17, 15)?;
        a.mov_imm64(16, 0xffff_0000)?;
        a.and_reg64(17, 17, 16)?;
        a.mov_imm64(16, 0x7f80_0000)?;
        a.and_reg64(15, 17, 16)?;
        a.cmp_reg64(15, 16)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.cmp_imm64(15, 0)?;
        a.b_cond(Condition::Ne, rounded_normal)?;
        a.mov_imm64(16, 0x8000_0000)?;
        a.and_reg64(17, 17, 16)?;
        a.bind(rounded_normal)?;
        a.fmov_s_from_w(0, 17)?;
        a.store_fp32(0, 1, 0)?;
        a.add_imm64(1, 1, 4)?;
        a.add_imm64(5, 5, 1)?;
        a.b(activation)?;
        a.bind(activation_done)?;
        a.lsr_imm64(14, 3, 6)?;
        a.lsl_imm64(14, 14, 6)?;
        a.bind(flush)?;
        a.cmp_reg64(14, 1)?;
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
        slots: NativePortableSiluMulSlots,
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

/// Source `bf16_activation`: finite guard, ties-to-even BF16 quantization,
/// and signed-zero handling, with the rounded value stored as FP32.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeBf16Activation {
    pub elements: u64,
}

impl NativeBf16Activation {
    pub fn emit_component_into(
        &self,
        values: TensorSlot,
        a: &mut RngdAssembler,
        invalid: Label,
    ) -> Result<(), String> {
        let bytes = self
            .elements
            .checked_mul(4)
            .ok_or("BF16 activation source extent overflows")?;
        if bytes == 0 {
            return Err(String::from(
                "BF16 activation needs positive source elements",
            ));
        }
        values.check(bytes)?;
        a.stage_hbm_slot(1, 0, values.table_slot, 9)?;
        if values.offset != 0 {
            a.mov_imm64(9, values.offset)?;
            a.add_reg64(1, 1, 9)?;
        }
        a.mov_reg64(2, 1)?;
        a.mov_imm64(3, self.elements)?;
        a.mov_imm64(4, 0)?;
        let scan = a.label();
        let scan_done = a.label();
        let rounded_normal = a.label();
        let flush = a.label();
        let flushed = a.label();
        a.bind(scan)?;
        a.cmp_reg64(4, 3)?;
        a.b_cond(Condition::Cs, scan_done)?;
        a.load_fp32(0, 1, 0)?;
        a.fmov_w_from_s(5, 0)?;
        a.mov_imm64(6, 0x7f80_0000)?;
        a.and_reg64(7, 5, 6)?;
        a.cmp_reg64(7, 6)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.lsr_imm64(7, 5, 16)?;
        a.mov_imm64(6, 1)?;
        a.and_reg64(7, 7, 6)?;
        a.mov_imm64(6, 0x7fff)?;
        a.add_reg64(8, 5, 6)?;
        a.add_reg64(8, 8, 7)?;
        a.mov_imm64(6, 0xffff_0000)?;
        a.and_reg64(8, 8, 6)?;
        a.mov_imm64(6, 0x7f80_0000)?;
        a.and_reg64(7, 8, 6)?;
        a.cmp_reg64(7, 6)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.cmp_imm64(7, 0)?;
        a.b_cond(Condition::Ne, rounded_normal)?;
        a.mov_imm64(6, 0x8000_0000)?;
        a.and_reg64(8, 8, 6)?;
        a.bind(rounded_normal)?;
        a.store(crate::compiler::isa::Width::Word, 8, 1, 0)?;
        a.add_imm64(1, 1, 4)?;
        a.add_imm64(4, 4, 1)?;
        a.b(scan)?;
        a.bind(scan_done)?;
        a.lsr_imm64(9, 2, 6)?;
        a.lsl_imm64(9, 9, 6)?;
        a.bind(flush)?;
        a.cmp_reg64(9, 1)?;
        a.b_cond(Condition::Cs, flushed)?;
        a.dc_cvac(9)?;
        a.add_imm64(9, 9, 64)?;
        a.b(flush)?;
        a.bind(flushed)?;
        a.dsb_sy();
        Ok(())
    }

    pub fn emit_slot_bound_task(
        &self,
        values: TensorSlot,
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        let invalid = a.label();
        self.emit_component_into(values, &mut a, invalid)?;
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}

/// Source sequential FP32 copy or residual accumulation over two disjoint
/// captured tensor slices. The source memory-flow receipt chooses the mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NativeFp32VectorMutation {
    Copy { elements: u64 },
    Add { elements: u64 },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeFp32VectorMutationSlots {
    pub source_fp32: TensorSlot,
    pub destination_fp32: TensorSlot,
}

impl NativeFp32VectorMutation {
    pub fn emit_component_into(
        &self,
        slots: NativeFp32VectorMutationSlots,
        a: &mut RngdAssembler,
    ) -> Result<(), String> {
        let elements = match self {
            Self::Copy { elements } | Self::Add { elements } => *elements,
        };
        let bytes = elements
            .checked_mul(4)
            .ok_or("FP32 vector mutation source extent overflows")?;
        if bytes == 0 {
            return Err(String::from(
                "FP32 vector mutation needs positive source elements",
            ));
        }
        slots.source_fp32.check(bytes)?;
        slots.destination_fp32.check(bytes)?;
        if slots.source_fp32.table_slot == slots.destination_fp32.table_slot
            && slots.source_fp32.offset
                < slots
                    .destination_fp32
                    .offset
                    .checked_add(bytes)
                    .ok_or("FP32 destination overflows")?
            && slots.destination_fp32.offset
                < slots
                    .source_fp32
                    .offset
                    .checked_add(bytes)
                    .ok_or("FP32 source overflows")?
        {
            return Err(String::from(
                "FP32 vector mutation has overlapping source allocations",
            ));
        }
        for (register, slice) in
            [(1_u8, slots.source_fp32), (2, slots.destination_fp32)]
        {
            a.stage_hbm_slot(register, 0, slice.table_slot, 9)?;
            if slice.offset != 0 {
                a.mov_imm64(9, slice.offset)?;
                a.add_reg64(register, register, 9)?;
            }
        }
        a.fpcr_ieee_nearest();
        a.mov_reg64(3, 2)?;
        a.mov_imm64(4, elements)?;
        a.mov_imm64(5, 0)?;
        let loop_start = a.label();
        let loop_done = a.label();
        let flush = a.label();
        let flushed = a.label();
        a.bind(loop_start)?;
        a.cmp_reg64(5, 4)?;
        a.b_cond(Condition::Cs, loop_done)?;
        a.load_fp32(0, 1, 0)?;
        if matches!(self, Self::Add { .. }) {
            a.load_fp32(1, 2, 0)?;
            a.fadd_s(0, 1, 0)?;
        }
        a.store_fp32(0, 2, 0)?;
        a.add_imm64(1, 1, 4)?;
        a.add_imm64(2, 2, 4)?;
        a.add_imm64(5, 5, 1)?;
        a.b(loop_start)?;
        a.bind(loop_done)?;
        a.lsr_imm64(9, 3, 6)?;
        a.lsl_imm64(9, 9, 6)?;
        a.bind(flush)?;
        a.cmp_reg64(9, 2)?;
        a.b_cond(Condition::Cs, flushed)?;
        a.dc_cvac(9)?;
        a.add_imm64(9, 9, 64)?;
        a.b(flush)?;
        a.bind(flushed)?;
        a.dsb_sy();
        Ok(())
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeFp32VectorMutationSlots,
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
