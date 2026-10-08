//! Compose native device instructions into an stage task.

use crate::compiler::{
    device::{NativeDeviceTask, TensorSlot},
    isa::{Condition, Label, RngdAssembler, Width},
};

pub(crate) struct DeviceTaskBuilder {
    assembler: RngdAssembler,
    invalid: Label,
}

impl DeviceTaskBuilder {
    pub fn new() -> Self {
        let mut assembler = RngdAssembler::new();
        let invalid = assembler.label();
        Self { assembler, invalid }
    }

    pub(crate) fn append_component<F>(&mut self, emit: F) -> Result<(), String>
    where
        F: FnOnce(&mut RngdAssembler, Label) -> Result<(), String>,
    {
        emit(&mut self.assembler, self.invalid)?;
        Ok(())
    }

    /// Emit a counted loop with its counter stored in an stage block.
    pub(crate) fn append_counted_loop<F>(
        &mut self,
        range: std::ops::Range<u64>,
        index_u64: TensorSlot,
        emit: F,
    ) -> Result<(), String>
    where
        F: FnOnce(&mut RngdAssembler, Label, TensorSlot) -> Result<(), String>,
    {
        index_u64.check(8)?;
        let a = &mut self.assembler;
        let loop_head = a.label();
        let loop_done = a.label();
        a.stage_hbm_slot(1, 0, index_u64.table_slot, 9)?;
        if index_u64.offset != 0 {
            a.mov_imm64(9, index_u64.offset)?;
            a.add_reg64(1, 1, 9)?;
        }
        a.mov_imm64(2, range.start)?;
        a.store(Width::Dword, 2, 1, 0)?;
        a.dc_cvac(1)?;
        a.dsb_sy();
        a.bind(loop_head)?;
        a.stage_hbm_slot(1, 0, index_u64.table_slot, 9)?;
        if index_u64.offset != 0 {
            a.mov_imm64(9, index_u64.offset)?;
            a.add_reg64(1, 1, 9)?;
        }
        a.load(Width::Dword, 2, 1, 0)?;
        a.mov_imm64(3, range.end)?;
        a.cmp_reg64(2, 3)?;
        a.b_cond(Condition::Cs, loop_done)?;
        emit(a, self.invalid, index_u64)?;
        a.stage_hbm_slot(1, 0, index_u64.table_slot, 9)?;
        if index_u64.offset != 0 {
            a.mov_imm64(9, index_u64.offset)?;
            a.add_reg64(1, 1, 9)?;
        }
        a.load(Width::Dword, 2, 1, 0)?;
        a.add_imm64(2, 2, 1)?;
        a.store(Width::Dword, 2, 1, 0)?;
        a.dc_cvac(1)?;
        a.dsb_sy();
        a.b(loop_head)?;
        a.bind(loop_done)?;
        Ok(())
    }

    pub fn finish(mut self) -> Result<NativeDeviceTask, String> {
        self.assembler.exit_runtime_pointer(0)?;
        self.assembler.bind(self.invalid)?;
        self.assembler.exit_runtime_pointer(3)?;
        Ok(NativeDeviceTask {
            bytes: self.assembler.finish()?,
            required_load_alignment: 256,
        })
    }
}

impl Default for DeviceTaskBuilder {
    fn default() -> Self {
        Self::new()
    }
}
