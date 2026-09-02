use crate::{
    ebpf::{
        ebpf_machine::model::{Machine, NUM_REGISTERS},
        isa::{self, BPF_ALU, BPF_CLASS, BPF_MOV, BPF_X, Instruction},
    },
    error::{ErrorKind, Result},
};

impl<'code, 'context> Machine<'code, 'context> {
    pub(super) fn alu(
        &mut self,
        instruction: Instruction,
        pc: usize,
    ) -> Result<()> {
        if instruction.dst >= 10 {
            return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
        }
        let operation = instruction.code & 0xf0;
        let source_register = instruction.code & BPF_X == BPF_X;
        let rhs = if operation == 0xd0 {
            self.read(instruction.dst, pc)?
        } else if source_register {
            if instruction.src >= NUM_REGISTERS as u8 {
                return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
            }
            self.read(instruction.src, pc)?
        } else {
            immediate(
                instruction.immediate,
                if instruction.code & BPF_CLASS == BPF_ALU {
                    32
                } else {
                    64
                },
            )
        };
        let lhs = if operation == BPF_MOV {
            0
        } else {
            self.read(instruction.dst, pc)?
        };
        let value = isa::alu(instruction, lhs, rhs)
            .ok_or_else(|| self.error(ErrorKind::UnsupportedInstruction, pc))?;
        self.write(instruction.dst, value, pc)?;
        self.pc = pc + 1;
        Ok(())
    }
}

pub(super) fn immediate(value: i32, bits: u8) -> u64 {
    if bits == 32 {
        u64::from(value as u32)
    } else {
        value as i64 as u64
    }
}
