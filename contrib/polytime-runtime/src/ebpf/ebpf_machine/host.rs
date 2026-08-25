use alloc::vec::Vec;

use polyasm::ByteOrder;
use polytime_compiler::emit::ebpf::{
    USER_EBPF_LOAD_BIG_HELPER, USER_EBPF_LOAD_HELPER,
    USER_EBPF_STORE_BIG_HELPER, USER_EBPF_STORE_HELPER,
};

use crate::{
    error::{ErrorKind, Result},
    syscall::{SyscallBuffer, SyscallRequest},
    value::Value,
};

use crate::ebpf::ebpf_machine::model::Machine;
use crate::ebpf::isa::Instruction;

impl<'code, 'context> Machine<'code, 'context> {
    pub(super) fn helper(
        &mut self,
        instruction: Instruction,
        pc: usize,
    ) -> Result<()> {
        if self.conformance {
            if instruction.dst != 0
                || instruction.src != 0
                || instruction.offset != 0
            {
                return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
            }
            return self.complete_conformance_call(pc);
        }
        match instruction.immediate {
            USER_EBPF_LOAD_HELPER | USER_EBPF_LOAD_BIG_HELPER => {
                if instruction.src != 0 {
                    return Err(
                        self.error(ErrorKind::UnsupportedInstruction, pc)
                    );
                }
                let width =
                    helper_width(instruction.offset).ok_or_else(|| {
                        self.error(ErrorKind::UnsupportedInstruction, pc)
                    })?;
                let address = self.read(0, pc)?;
                let order = if instruction.immediate == USER_EBPF_LOAD_HELPER {
                    ByteOrder::Little
                } else {
                    ByteOrder::Big
                };
                let value = self.guest_load(address, width, order, pc)?;
                self.write(instruction.dst, value, pc)
            }
            USER_EBPF_STORE_HELPER | USER_EBPF_STORE_BIG_HELPER => {
                if instruction.dst != 0 {
                    return Err(
                        self.error(ErrorKind::UnsupportedInstruction, pc)
                    );
                }
                let width =
                    helper_width(instruction.offset).ok_or_else(|| {
                        self.error(ErrorKind::UnsupportedInstruction, pc)
                    })?;
                let address = self.read(0, pc)?;
                let value = self.read(instruction.src, pc)?;
                let order = if instruction.immediate == USER_EBPF_STORE_HELPER {
                    ByteOrder::Little
                } else {
                    ByteOrder::Big
                };
                self.guest_store(address, width, value, order, pc)
            }
            number => self.syscall(instruction, number, pc),
        }
    }

    fn syscall(
        &mut self,
        instruction: Instruction,
        number: i32,
        pc: usize,
    ) -> Result<()> {
        let number = u16::try_from(number)
            .ok()
            .and_then(::polyasm::Syscall::from_number)
            .ok_or_else(|| self.error(ErrorKind::UnsupportedSyscall, pc))?;
        let count = usize::try_from(instruction.offset)
            .ok()
            .filter(|&count| count == number.parameters().len())
            .ok_or_else(|| self.error(ErrorKind::InvalidArgument, pc))?;
        let first = usize::from(instruction.src);
        let end = first
            .checked_add(count)
            .filter(|&end| first != 0 && end <= 10)
            .ok_or_else(|| self.error(ErrorKind::InvalidArgument, pc))?;
        let args = (first..end)
            .map(|register| self.read(register as u8, pc).map(Value::u64))
            .collect::<Result<Vec<_>>>()?;
        let request = SyscallRequest::from_values(
            number,
            &args,
            self.context.memory.len(),
            u32::MAX,
            pc as u32,
        )?;
        let maximum = request.len() as u64;
        let range = request.memory();
        let memory = &mut self.context.memory.as_mut_slice()[range];
        let memory = match number {
            ::polyasm::Syscall::EdmaRead | ::polyasm::Syscall::EpipeReceive => {
                SyscallBuffer::GuestWrite(memory)
            }
            ::polyasm::Syscall::EdmaWrite | ::polyasm::Syscall::EpipeSend => {
                SyscallBuffer::GuestRead(memory)
            }
        };
        let transferred =
            self.context
                .host
                .syscall(request, memory, u32::MAX, pc as u32)?;
        if transferred > maximum {
            return Err(self.error(ErrorKind::InvalidArgument, pc));
        }
        self.write(instruction.dst, transferred, pc)
    }
}

fn helper_width(offset: i16) -> Option<usize> {
    usize::try_from(offset)
        .ok()
        .filter(|width| matches!(width, 1 | 2 | 4 | 8))
}
