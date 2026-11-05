//! Selected uBPF operands retain closed register names until wire encoding.

use ::polyasm_format::{executable::Opcode, register::Register};
use ::polytime_core::Result;
use ::wasm_direct_core::error::error;

/// One selected opcode and its named register operands.
///
/// Empty slots carry no register. The default value is an unwritten selection
/// buffer cell, and lowering it as an instruction ends with an error.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Selected {
    pub(crate) opcode: Option<Opcode>,
    pub(crate) table_target: Option<u32>,
    pub(crate) registers: [Option<Register>; ::polyasm_format::SCHEMA_SLOTS],
    pub(crate) private_slot: Option<::polyasm_format::spill::Slot>,
    pub(crate) immediate: i64,
    pub(crate) auxiliary: u32,
    pub(crate) target: Option<u32>,
    pub(crate) callee: Option<u32>,
    pub(crate) pc: u32,
    pub(crate) shift: Option<u8>,
}

impl Selected {
    pub(crate) fn opcode(&self) -> Result<Opcode> {
        self.opcode.ok_or_else(|| {
            error!(InvalidData, "an unwritten selection names no opcode")
        })
    }

    /// Transcodes to the shared eBPF encoder's instruction-field view.
    pub(crate) fn encoding(&self) -> Result<::polytime_machine_ebpf::Selected> {
        let mut registers = self
            .registers
            .map(|register| register.map_or(0, Register::number));
        if let Some(shift) = self.shift {
            registers[2] = shift;
        }
        Ok(::polytime_machine_ebpf::Selected {
            operation: u32::from(self.opcode()?.tag()),
            registers,
            private_slot: self.private_slot,
            immediate: self.immediate,
            auxiliary: self.auxiliary,
            target: self.target,
            callee: self.callee,
            pc: self.pc,
        })
    }
}
