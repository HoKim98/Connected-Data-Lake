//! Native BF16 projection and SiLU MLP NPU instructions.

use crate::compiler::{
    device::{
        NativeDeviceTask, NativePortableSiluMul, NativePortableSiluMulSlots,
        TensorSlot,
    },
    isa::{Condition, Label, RngdAssembler, Width},
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeExactBf16Projection {
    pub rows: u64,
    pub columns: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeExactBf16ProjectionSlots {
    pub input_fp32: TensorSlot,
    pub weights_bf16: TensorSlot,
    pub bias_fp32: Option<TensorSlot>,
    pub output_fp32: TensorSlot,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeExactIndexedBf16ProjectionSlots {
    pub input_fp32: TensorSlot,
    pub index_u64: TensorSlot,
    pub bias_fp32: Option<TensorSlot>,
    pub output_fp32: TensorSlot,
}

enum IndexedWeightSource<'a> {
    Slot(TensorSlot, &'a [TensorSlot]),
    Register(u8, &'a [TensorSlot]),
}

impl NativeExactBf16Projection {
    pub fn new(rows: u64, columns: u64) -> Result<Self, String> {
        if rows == 0 || columns == 0 {
            return Err(String::from(
                "BF16 projection needs positive rows and columns",
            ));
        }
        rows.checked_mul(columns)
            .and_then(|value| value.checked_mul(2))
            .ok_or("BF16 projection weight bytes overflow")?;
        columns
            .checked_mul(4)
            .ok_or("BF16 projection input bytes overflow")?;
        rows.checked_mul(4)
            .ok_or("BF16 projection output bytes overflow")?;
        Ok(Self { rows, columns })
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeExactBf16ProjectionSlots,
    ) -> Result<NativeDeviceTask, String> {
        self.emit_task(slots, None)
    }

    pub(crate) fn append_bound_component(
        &self,
        assembler: &mut RngdAssembler,
        invalid: Label,
        slots: NativeExactBf16ProjectionSlots,
    ) -> Result<(), String> {
        self.append_task(assembler, slots, None, Some(invalid))
    }

    pub(crate) fn emit_indexed_slot_bound_task(
        &self,
        slots: NativeExactIndexedBf16ProjectionSlots,
        selection: &[TensorSlot],
    ) -> Result<NativeDeviceTask, String> {
        self.emit_task(
            NativeExactBf16ProjectionSlots {
                input_fp32: slots.input_fp32,
                weights_bf16: *selection
                    .first()
                    .ok_or("BF16 projection needs a weight matrix")?,
                bias_fp32: slots.bias_fp32,
                output_fp32: slots.output_fp32,
            },
            Some(IndexedWeightSource::Slot(slots.index_u64, selection)),
        )
    }

    pub(crate) fn append_indexed_slot_bound_task_from_slot(
        &self,
        assembler: &mut RngdAssembler,
        slots: NativeExactIndexedBf16ProjectionSlots,
        selection: &[TensorSlot],
    ) -> Result<(), String> {
        self.append_task(
            assembler,
            NativeExactBf16ProjectionSlots {
                input_fp32: slots.input_fp32,
                weights_bf16: *selection
                    .first()
                    .ok_or("BF16 projection needs a weight matrix")?,
                bias_fp32: slots.bias_fp32,
                output_fp32: slots.output_fp32,
            },
            Some(IndexedWeightSource::Slot(slots.index_u64, selection)),
            None,
        )
    }

    pub(crate) fn append_indexed_slot_bound_component(
        &self,
        assembler: &mut RngdAssembler,
        invalid: Label,
        slots: NativeExactIndexedBf16ProjectionSlots,
        selection: &[TensorSlot],
    ) -> Result<(), String> {
        self.append_task(
            assembler,
            NativeExactBf16ProjectionSlots {
                input_fp32: slots.input_fp32,
                weights_bf16: *selection
                    .first()
                    .ok_or("BF16 projection needs a weight matrix")?,
                bias_fp32: slots.bias_fp32,
                output_fp32: slots.output_fp32,
            },
            Some(IndexedWeightSource::Slot(slots.index_u64, selection)),
            Some(invalid),
        )
    }

    pub(crate) fn append_index_seed_from_register(
        assembler: &mut RngdAssembler,
        index_u64: TensorSlot,
        source_register: u8,
    ) -> Result<(), String> {
        index_u64.check(8)?;
        if !(20..=27).contains(&source_register) {
            return Err(String::from(
                "BF16 projection source counter needs a preserved entry register",
            ));
        }
        assembler.stage_hbm_slot(11, 0, index_u64.table_slot, 15)?;
        if index_u64.offset != 0 {
            assembler.mov_imm64(15, index_u64.offset)?;
            assembler.add_reg64(11, 11, 15)?;
        }
        assembler.store(Width::Dword, source_register, 11, 0)?;
        Ok(())
    }

    pub(crate) fn append_indexed_slot_bound_task(
        &self,
        assembler: &mut RngdAssembler,
        slots: NativeExactBf16ProjectionSlots,
        selection: &[TensorSlot],
        source_index_register: u8,
    ) -> Result<(), String> {
        if !(20..=27).contains(&source_index_register) {
            return Err(String::from(
                "BF16 projection source index needs a preserved controller register",
            ));
        }
        self.append_task(
            assembler,
            slots,
            Some(IndexedWeightSource::Register(
                source_index_register,
                selection,
            )),
            None,
        )
    }

    fn emit_task(
        &self,
        slots: NativeExactBf16ProjectionSlots,
        indexed: Option<IndexedWeightSource<'_>>,
    ) -> Result<NativeDeviceTask, String> {
        let mut assembler = RngdAssembler::new();
        self.append_task(&mut assembler, slots, indexed, None)?;
        assembler.exit_runtime_pointer(0)?;
        Ok(NativeDeviceTask {
            bytes: assembler.finish()?,
            required_load_alignment: 256,
        })
    }

    fn append_task(
        &self,
        a: &mut RngdAssembler,
        slots: NativeExactBf16ProjectionSlots,
        indexed: Option<IndexedWeightSource<'_>>,
        shared_invalid: Option<Label>,
    ) -> Result<(), String> {
        let checked = Self::new(self.rows, self.columns)?;
        let weight_bytes = checked
            .rows
            .checked_mul(checked.columns)
            .and_then(|value| value.checked_mul(2))
            .ok_or("BF16 projection weight bytes overflow")?;
        let mut spans = vec![
            (slots.input_fp32, checked.columns * 4),
            (slots.output_fp32, checked.rows * 4),
        ];
        if let Some(source) = &indexed {
            let entries = match source {
                IndexedWeightSource::Slot(index, entries) => {
                    spans.push((*index, 8));
                    *entries
                }
                IndexedWeightSource::Register(_, entries) => *entries,
            };
            for entry in entries {
                if !spans.iter().any(|(slice, _)| *slice == *entry) {
                    spans.push((*entry, weight_bytes));
                }
            }
        } else {
            spans.push((slots.weights_bf16, weight_bytes));
        }
        if let Some(bias) = slots.bias_fp32 {
            spans.push((bias, checked.rows * 4));
        }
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
                            .ok_or("BF16 projection stage slice overflows")?
                    && b.offset
                        < a.offset
                            .checked_add(a_bytes)
                            .ok_or("BF16 projection stage slice overflows")?
                {
                    return Err(String::from(
                        "BF16 projection stage slices overlap",
                    ));
                }
            }
        }
        for (register, slice) in
            [(1_u8, slots.input_fp32), (4, slots.output_fp32)]
        {
            a.stage_hbm_slot(register, 0, slice.table_slot, 15)?;
            if slice.offset != 0 {
                a.mov_imm64(15, slice.offset)?;
                a.add_reg64(register, register, 15)?;
            }
        }
        if let Some(slice) = slots.bias_fp32 {
            a.stage_hbm_slot(2, 0, slice.table_slot, 15)?;
            if slice.offset != 0 {
                a.mov_imm64(15, slice.offset)?;
                a.add_reg64(2, 2, 15)?;
            }
        }
        let invalid = shared_invalid.unwrap_or_else(|| a.label());
        if let Some(source) = indexed {
            let (index_register, entries) = match source {
                IndexedWeightSource::Slot(index, entries) => {
                    a.stage_hbm_slot(11, 0, index.table_slot, 15)?;
                    if index.offset != 0 {
                        a.mov_imm64(15, index.offset)?;
                        a.add_reg64(11, 11, 15)?;
                    }
                    a.load(Width::Dword, 11, 11, 0)?;
                    (11, entries)
                }
                IndexedWeightSource::Register(register, entries) => {
                    (register, entries)
                }
            };
            let selected = a.label();
            for (index, entry) in entries.iter().enumerate() {
                let next = a.label();
                a.mov_imm64(12, index as u64)?;
                a.cmp_reg64(index_register, 12)?;
                a.b_cond(Condition::Ne, next)?;
                a.stage_hbm_slot(3, 0, entry.table_slot, 15)?;
                if entry.offset != 0 {
                    a.mov_imm64(15, entry.offset)?;
                    a.add_reg64(3, 3, 15)?;
                }
                a.b(selected)?;
                a.bind(next)?;
            }
            a.b(invalid)?;
            a.bind(selected)?;
        } else {
            a.stage_hbm_slot(3, 0, slots.weights_bf16.table_slot, 15)?;
            if slots.weights_bf16.offset != 0 {
                a.mov_imm64(15, slots.weights_bf16.offset)?;
                a.add_reg64(3, 3, 15)?;
            }
        }
        a.fpcr_ieee_nearest();
        a.mov_imm64(5, checked.rows)?;
        a.mov_imm64(6, checked.columns)?;
        a.mov_imm64(7, 0)?;
        a.mov_reg64(10, 4)?;
        let row_loop = a.label();
        let row_done = a.label();
        let column_loop = a.label();
        let column_done = a.label();
        let rounded_normal = a.label();
        a.bind(row_loop)?;
        a.cmp_reg64(7, 5)?;
        a.b_cond(Condition::Cs, row_done)?;
        a.mov_reg64(9, 1)?;
        a.mov_imm64(8, 0)?;
        a.fmov_s_from_w(0, 31)?;
        a.bind(column_loop)?;
        a.cmp_reg64(8, 6)?;
        a.b_cond(Condition::Cs, column_done)?;
        a.load(Width::Half, 11, 3, 0)?;
        a.lsl_imm64(11, 11, 16)?;
        a.fmov_s_from_w(1, 11)?;
        a.load_fp32(2, 9, 0)?;
        a.fmul_s(3, 1, 2)?;
        a.fadd_s(0, 0, 3)?;
        a.add_imm64(3, 3, 2)?;
        a.add_imm64(9, 9, 4)?;
        a.add_imm64(8, 8, 1)?;
        a.b(column_loop)?;
        a.bind(column_done)?;
        a.fmov_w_from_s(11, 0)?;
        a.mov_imm64(14, 0x7f80_0000)?;
        a.and_reg64(12, 11, 14)?;
        a.cmp_reg64(12, 14)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.lsr_imm64(12, 11, 16)?;
        a.mov_imm64(14, 1)?;
        a.and_reg64(12, 12, 14)?;
        a.mov_imm64(14, 0x7fff)?;
        a.add_reg64(13, 11, 14)?;
        a.add_reg64(13, 13, 12)?;
        a.mov_imm64(14, 0xffff_0000)?;
        a.and_reg64(13, 13, 14)?;
        a.mov_imm64(14, 0x7f80_0000)?;
        a.and_reg64(12, 13, 14)?;
        a.cmp_reg64(12, 14)?;
        a.b_cond(Condition::Eq, invalid)?;
        a.cmp_imm64(12, 0)?;
        a.b_cond(Condition::Ne, rounded_normal)?;
        a.mov_imm64(14, 0x8000_0000)?;
        a.and_reg64(13, 13, 14)?;
        a.bind(rounded_normal)?;
        a.fmov_s_from_w(0, 13)?;
        if slots.bias_fp32.is_some() {
            a.load_fp32(1, 2, 0)?;
            a.add_imm64(2, 2, 4)?;
        } else {
            a.fmov_s_from_w(1, 31)?;
        }
        a.fadd_s(0, 0, 1)?;
        a.store_fp32(0, 4, 0)?;
        a.add_imm64(4, 4, 4)?;
        a.add_imm64(7, 7, 1)?;
        a.b(row_loop)?;
        a.bind(row_done)?;
        a.lsr_imm64(14, 10, 6)?;
        a.lsl_imm64(14, 14, 6)?;
        let flush = a.label();
        let flushed = a.label();
        a.bind(flush)?;
        a.cmp_reg64(14, 4)?;
        a.b_cond(Condition::Cs, flushed)?;
        a.dc_cvac(14)?;
        a.add_imm64(14, 14, 64)?;
        a.b(flush)?;
        a.bind(flushed)?;
        a.dsb_sy();
        if shared_invalid.is_none() {
            let done = a.label();
            a.b(done)?;
            a.bind(invalid)?;
            a.exit_runtime_pointer(3)?;
            a.bind(done)?;
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeBf16BranchProjectionSlots {
    pub input_fp32: TensorSlot,
    pub first_fp32: TensorSlot,
    pub second_fp32: TensorSlot,
    pub output_fp32: TensorSlot,
    pub index_u64: TensorSlot,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeBf16BranchProjection {
    pub input_elements: u64,
    pub branch_elements: u64,
}

impl NativeBf16BranchProjection {
    pub fn emit_component_into(
        &self,
        a: &mut RngdAssembler,
        invalid: Label,
        slots: NativeBf16BranchProjectionSlots,
        first: &[TensorSlot],
        second: &[TensorSlot],
        final_projection: &[TensorSlot],
    ) -> Result<(), String> {
        let branch = NativeExactBf16Projection::new(
            self.branch_elements,
            self.input_elements,
        )?;
        let final_shape = NativeExactBf16Projection::new(
            self.input_elements,
            self.branch_elements,
        )?;
        for (selection, output) in
            [(first, slots.first_fp32), (second, slots.second_fp32)]
        {
            branch.append_indexed_slot_bound_component(
                a,
                invalid,
                NativeExactIndexedBf16ProjectionSlots {
                    input_fp32: slots.input_fp32,
                    index_u64: slots.index_u64,
                    bias_fp32: None,
                    output_fp32: output,
                },
                selection,
            )?;
        }
        NativePortableSiluMul {
            elements: self.branch_elements,
        }
        .emit_component(
            NativePortableSiluMulSlots {
                gate_fp32: slots.first_fp32,
                up_fp32: slots.second_fp32,
            },
            a,
            invalid,
        )?;
        final_shape.append_indexed_slot_bound_component(
            a,
            invalid,
            NativeExactIndexedBf16ProjectionSlots {
                input_fp32: slots.first_fp32,
                index_u64: slots.index_u64,
                bias_fp32: None,
                output_fp32: slots.output_fp32,
            },
            final_projection,
        )
    }

    pub fn emit_slot_bound_task(
        &self,
        slots: NativeBf16BranchProjectionSlots,
        first: &[TensorSlot],
        second: &[TensorSlot],
        final_projection: &[TensorSlot],
    ) -> Result<NativeDeviceTask, String> {
        let mut a = RngdAssembler::new();
        let invalid = a.label();
        self.emit_component_into(
            &mut a,
            invalid,
            slots,
            first,
            second,
            final_projection,
        )?;
        a.exit_runtime_pointer(0)?;
        a.bind(invalid)?;
        a.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: a.finish()?,
            required_load_alignment: 256,
        })
    }
}
