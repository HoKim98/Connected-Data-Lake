use crate::{
    ebpf::{
        ebpf_machine::{model::Machine, validation::decode},
        isa::{
            BPF_ALU, BPF_ALU64, BPF_CLASS, BPF_DW, BPF_IMM, BPF_JMP, BPF_JMP32,
            BPF_LD, BPF_LDX, BPF_ST, BPF_STX,
        },
    },
    error::{ErrorKind, Result},
};

impl<'code, 'context> Machine<'code, 'context> {
    pub(super) fn run_inner(&mut self) -> Result<(u64, usize)> {
        loop {
            if self.remaining == 0 {
                return Err(self.error(ErrorKind::FuelExhausted, self.pc));
            }
            self.remaining -= 1;
            let pc = self.pc;
            let instruction = decode(self.code, pc, self.block)?;
            if instruction.code == BPF_LD | BPF_DW | BPF_IMM {
                self.load_immediate(instruction, pc)?;
                continue;
            }
            match instruction.code & BPF_CLASS {
                BPF_ALU | BPF_ALU64 => self.alu(instruction, pc)?,
                BPF_JMP | BPF_JMP32 => {
                    if let Some(result) = self.jump(instruction, pc)? {
                        return Ok((result, self.guest_guard_checks));
                    }
                }
                BPF_LDX => self.load(instruction, pc)?,
                BPF_ST => self.store_immediate(instruction, pc)?,
                BPF_STX => self.store(instruction, pc)?,
                _ => {
                    return Err(
                        self.error(ErrorKind::UnsupportedInstruction, pc)
                    );
                }
            }
        }
    }
}
