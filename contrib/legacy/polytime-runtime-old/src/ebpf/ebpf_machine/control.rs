use polytime_compiler::emit::ebpf::USER_EBPF_RESULT_REGISTER;

use crate::{
    ebpf::{
        ebpf_machine::{
            arithmetic::immediate,
            model::{
                CallFrame, MAX_CALL_DEPTH, Machine, NUM_REGISTERS, STACK_BASE,
                STACK_BYTES, STACK_STORAGE_BYTES,
            },
        },
        isa::{
            self, BPF_CALL, BPF_CLASS, BPF_EXIT, BPF_JA, BPF_JMP, BPF_JMP32,
            BPF_X, INSTRUCTION_BYTES, Instruction,
        },
    },
    error::{ErrorKind, Result},
};

impl<'code, 'context> Machine<'code, 'context> {
    pub(super) fn jump(
        &mut self,
        instruction: Instruction,
        pc: usize,
    ) -> Result<Option<u64>> {
        let operation = instruction.code & 0xf0;
        if operation == BPF_EXIT {
            if instruction.code != BPF_JMP | BPF_EXIT {
                return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
            }
            if self.call_depth != 0 {
                self.read(USER_EBPF_RESULT_REGISTER, pc)?;
                self.return_from_call();
                return Ok(None);
            }
            return self.read(USER_EBPF_RESULT_REGISTER, pc).map(Some);
        }
        if operation == BPF_CALL {
            match instruction.code {
                code if code == BPF_JMP | BPF_CALL
                    && self.conformance
                    && instruction.src == 1
                    && instruction.offset == 0 =>
                {
                    self.call_local(pc, instruction.immediate)?;
                }
                code if code == BPF_JMP | BPF_CALL => {
                    self.helper(instruction, pc)?;
                    self.pc = pc + 1;
                }
                code if code == BPF_JMP | BPF_CALL | BPF_X
                    && self.conformance =>
                {
                    let register = instruction.dst;
                    self.read(register, pc)?;
                    self.complete_conformance_call(pc)?;
                    self.pc = pc + 1;
                }
                _ => {
                    return Err(
                        self.error(ErrorKind::UnsupportedInstruction, pc)
                    );
                }
            }
            return Ok(None);
        }
        if operation == BPF_JA {
            self.pc = match instruction.code {
                code if code == BPF_JMP | BPF_JA => {
                    self.jump_target(pc, i64::from(instruction.offset))?
                }
                code if code == BPF_JMP32 | BPF_JA => {
                    self.jump_target(pc, i64::from(instruction.immediate))?
                }
                _ => {
                    return Err(
                        self.error(ErrorKind::UnsupportedInstruction, pc)
                    );
                }
            };
            return Ok(None);
        }
        if instruction.dst >= 10 {
            return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
        }
        let bits = if instruction.code & BPF_CLASS == BPF_JMP32 {
            32
        } else {
            64
        };
        let lhs = self.read(instruction.dst, pc)?;
        let rhs = if instruction.code & BPF_X == BPF_X {
            if instruction.src >= NUM_REGISTERS as u8 {
                return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
            }
            self.read(instruction.src, pc)?
        } else {
            immediate(instruction.immediate, bits)
        };
        let taken = isa::jump(operation, lhs, rhs, bits)
            .ok_or_else(|| self.error(ErrorKind::UnsupportedInstruction, pc))?;
        self.pc = if taken {
            self.jump_target(pc, i64::from(instruction.offset))?
        } else {
            pc + 1
        };
        Ok(None)
    }

    fn call_local(&mut self, pc: usize, offset: i32) -> Result<()> {
        if self.call_depth >= MAX_CALL_DEPTH - 1 {
            return Err(self.error(ErrorKind::CallDepthExceeded, pc));
        }
        let target = self.jump_target(pc, i64::from(offset))?;
        let frame = CallFrame {
            initialized: [
                self.initialized[6],
                self.initialized[7],
                self.initialized[8],
                self.initialized[9],
            ],
            registers: [
                self.registers[6],
                self.registers[7],
                self.registers[8],
                self.registers[9],
            ],
            return_pc: pc + 1,
            stack_pointer: self.registers[10],
        };
        self.frames[self.call_depth] = frame;
        self.call_depth += 1;
        self.stack_initialized[stack_frame(self.call_depth)].fill(false);
        self.initialized[USER_EBPF_RESULT_REGISTER as usize] = false;
        self.registers[10] =
            STACK_BASE - (self.call_depth * STACK_BYTES) as u64;
        self.pc = target;
        Ok(())
    }

    #[inline]
    pub(super) fn complete_conformance_call(
        &mut self,
        pc: usize,
    ) -> Result<()> {
        self.initialized[1..6].fill(false);
        self.write(0, 0, pc)
    }

    fn return_from_call(&mut self) {
        self.call_depth -= 1;
        let frame = self.frames[self.call_depth];
        self.initialized[6..10].copy_from_slice(&frame.initialized);
        self.registers[6..10].copy_from_slice(&frame.registers);
        self.initialized[1..6].fill(false);
        self.registers[10] = frame.stack_pointer;
        self.pc = frame.return_pc;
    }

    fn jump_target(&self, pc: usize, offset: i64) -> Result<usize> {
        let target = i64::try_from(pc + 1)
            .ok()
            .and_then(|pc| pc.checked_add(offset))
            .and_then(|target| usize::try_from(target).ok())
            .filter(|&target| target < self.code.len() / INSTRUCTION_BYTES)
            .ok_or_else(|| self.error(ErrorKind::Trap, pc))?;
        Ok(target)
    }
}

fn stack_frame(depth: usize) -> ::core::ops::Range<usize> {
    let end = STACK_STORAGE_BYTES - depth * STACK_BYTES;
    end - STACK_BYTES..end
}
