// Copyright 2026 PolyASM contributors.
// SPDX-License-Identifier: Apache-2.0

//! Fixed-memory eBPF machine, call frames, and helper dispatch.

extern crate alloc;

use alloc::vec::Vec;

use polyasm_compiler::emit::ebpf::{
    USER_EBPF_LOAD_HELPER, USER_EBPF_STORE_HELPER,
};

use super::isa::{
    self, BPF_ADD, BPF_ALU, BPF_ALU64, BPF_AND, BPF_ATOMIC, BPF_CALL,
    BPF_CLASS, BPF_CMPXCHG, BPF_DW, BPF_EXIT, BPF_FETCH, BPF_IMM, BPF_JA,
    BPF_JMP, BPF_JMP32, BPF_LD, BPF_LDX, BPF_MEM, BPF_MEMSX, BPF_MOV, BPF_ST,
    BPF_STX, BPF_X, BPF_XCHG, BPF_XOR, INSTRUCTION_BYTES, Instruction,
};
use crate::{
    error::{Error, ErrorKind, Result},
    hybrid::RegionContext,
    syscall::{SyscallBuffer, SyscallRequest},
    value::Value,
};

const MAX_INSTRUCTIONS: usize = 4_096;
const MAX_CALL_DEPTH: usize = 8;
const MAX_EXECUTED_INSTRUCTIONS: usize = 1_000_000;
const NUM_REGISTERS: usize = 11;
const STACK_BYTES: usize = 512;
const STACK_STORAGE_BYTES: usize = STACK_BYTES * MAX_CALL_DEPTH;
const GUEST_BASE: u64 = 0x0000_0001_0000_0000;
const STACK_BASE: u64 = 0x4000_0000_0000_0000;

pub(super) struct Machine<'code, 'context> {
    block: u32,
    call_depth: usize,
    code: &'code [u8],
    conformance: bool,
    context: RegionContext<'context>,
    frames: [CallFrame; MAX_CALL_DEPTH],
    initialized: [bool; NUM_REGISTERS],
    input_len: usize,
    pc: usize,
    registers: [u64; NUM_REGISTERS],
    remaining: usize,
    stack: [u8; STACK_STORAGE_BYTES],
    stack_initialized: [bool; STACK_STORAGE_BYTES],
}

#[derive(Copy, Clone)]
struct CallFrame {
    initialized: [bool; 4],
    registers: [u64; 4],
    return_pc: usize,
    stack_pointer: u64,
}

#[derive(Clone)]
enum MemoryLocation {
    Guest(core::ops::Range<usize>),
    Stack(core::ops::Range<usize>),
}

impl CallFrame {
    const EMPTY: Self = Self {
        initialized: [false; 4],
        registers: [0; 4],
        return_pc: 0,
        stack_pointer: STACK_BASE,
    };
}

impl<'code, 'context> Machine<'code, 'context> {
    pub(super) fn new(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
    ) -> Result<Self> {
        Self::with_abi(code, context, block, None)
    }

    pub(super) fn conformance(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
        input_len: usize,
    ) -> Result<Self> {
        Self::with_abi(code, context, block, Some(input_len))
    }

    fn with_abi(
        code: &'code [u8],
        context: RegionContext<'context>,
        block: u32,
        input_len: Option<usize>,
    ) -> Result<Self> {
        validate_code(code, block)?;
        if input_len.is_some_and(|input_len| input_len > context.memory.len()) {
            return Err(Error::new(
                ErrorKind::MemoryOutOfBounds,
                u32::MAX,
                block,
            ));
        }
        let mut initialized = [false; NUM_REGISTERS];
        initialized[10] = true;
        let mut registers = [0; NUM_REGISTERS];
        registers[10] = STACK_BASE;
        if let Some(input_len) = input_len {
            initialized[1] = true;
            initialized[2] = true;
            registers[1] = GUEST_BASE;
            registers[2] = input_len as u64;
        }
        Ok(Self {
            block,
            call_depth: 0,
            code,
            conformance: input_len.is_some(),
            context,
            frames: [CallFrame::EMPTY; MAX_CALL_DEPTH],
            initialized,
            input_len: input_len.unwrap_or(0),
            pc: 0,
            registers,
            remaining: MAX_EXECUTED_INSTRUCTIONS,
            stack: [0; STACK_STORAGE_BYTES],
            stack_initialized: [false; STACK_STORAGE_BYTES],
        })
    }

    pub(super) fn run(mut self) -> Result<u64> {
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
                        return Ok(result);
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

    fn alu(&mut self, instruction: Instruction, pc: usize) -> Result<()> {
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

    fn jump(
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
                self.return_from_call();
                return Ok(None);
            }
            return self.read(0, pc).map(Some);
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
                    self.write(0, 0, pc)?;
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

    fn helper(&mut self, instruction: Instruction, pc: usize) -> Result<()> {
        if self.conformance
            && instruction.dst == 0
            && instruction.src == 0
            && instruction.offset == 0
        {
            return self.write(0, 0, pc);
        }
        match instruction.immediate {
            USER_EBPF_LOAD_HELPER => {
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
                let value = self.guest_load(address, width, pc)?;
                self.write(instruction.dst, value, pc)
            }
            USER_EBPF_STORE_HELPER => {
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
                self.guest_store(address, width, value, pc)
            }
            number => self.syscall(instruction, number, pc),
        }
    }

    fn call_local(&mut self, pc: usize, offset: i32) -> Result<()> {
        if self.call_depth >= MAX_CALL_DEPTH - 1 {
            return Err(self.error(ErrorKind::FuelExhausted, pc));
        }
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
        self.registers[10] =
            STACK_BASE - (self.call_depth * STACK_BYTES) as u64;
        self.pc = self.jump_target(pc, i64::from(offset))?;
        Ok(())
    }

    fn return_from_call(&mut self) {
        self.call_depth -= 1;
        let frame = self.frames[self.call_depth];
        self.initialized[6..10].copy_from_slice(&frame.initialized);
        self.registers[6..10].copy_from_slice(&frame.registers);
        self.registers[10] = frame.stack_pointer;
        self.pc = frame.return_pc;
    }

    fn syscall(
        &mut self,
        instruction: Instruction,
        number: i32,
        pc: usize,
    ) -> Result<()> {
        let number = u16::try_from(number)
            .ok()
            .and_then(polyasm::Syscall::from_number)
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
            polyasm::Syscall::EdmaRead | polyasm::Syscall::EpipeReceive => {
                SyscallBuffer::GuestWrite(memory)
            }
            polyasm::Syscall::EdmaWrite | polyasm::Syscall::EpipeSend => {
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

    fn load(&mut self, instruction: Instruction, pc: usize) -> Result<()> {
        let (width, signed) =
            isa::memory_width(instruction.code, BPF_LDX | BPF_MEM)
                .map(|width| (width, false))
                .or_else(|| {
                    isa::memory_width(instruction.code, BPF_LDX | BPF_MEMSX)
                        .map(|width| (width, true))
                })
                .ok_or_else(|| {
                    self.error(ErrorKind::UnsupportedInstruction, pc)
                })?;
        let base = self.read(instruction.src, pc)?;
        let location =
            self.memory_location(base, instruction.offset, width, pc)?;
        let mut value = self.read_location(&location, pc)?;
        if signed {
            value = isa::sign_extend(value, (width * 8) as u8).ok_or_else(
                || self.error(ErrorKind::UnsupportedInstruction, pc),
            )?;
        }
        self.write(instruction.dst, value, pc)?;
        self.pc = pc + 1;
        Ok(())
    }

    fn store_immediate(
        &mut self,
        instruction: Instruction,
        pc: usize,
    ) -> Result<()> {
        let width = isa::memory_width(instruction.code, BPF_ST | BPF_MEM)
            .ok_or_else(|| self.error(ErrorKind::UnsupportedInstruction, pc))?;
        let base = self.read(instruction.dst, pc)?;
        let location =
            self.memory_location(base, instruction.offset, width, pc)?;
        self.write_location(
            &location,
            instruction.immediate as i64 as u64,
            width,
        );
        self.pc = pc + 1;
        Ok(())
    }

    fn store(&mut self, instruction: Instruction, pc: usize) -> Result<()> {
        if instruction.code & 0xe0 == BPF_ATOMIC {
            return self.atomic(instruction, pc);
        }
        let width = isa::memory_width(instruction.code, BPF_STX | BPF_MEM)
            .ok_or_else(|| self.error(ErrorKind::UnsupportedInstruction, pc))?;
        let base = self.read(instruction.dst, pc)?;
        let value = self.read(instruction.src, pc)?;
        let location =
            self.memory_location(base, instruction.offset, width, pc)?;
        self.write_location(&location, value, width);
        self.pc = pc + 1;
        Ok(())
    }

    fn atomic(&mut self, instruction: Instruction, pc: usize) -> Result<()> {
        let width = isa::memory_width(instruction.code, BPF_STX | BPF_ATOMIC)
            .filter(|&width| matches!(width, 4 | 8))
            .ok_or_else(|| self.error(ErrorKind::UnsupportedInstruction, pc))?;
        if instruction.src >= 10 {
            return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
        }
        let base = self.read(instruction.dst, pc)?;
        let location =
            self.memory_location(base, instruction.offset, width, pc)?;
        let previous = self.read_location(&location, pc)?;
        let operand = self.read(instruction.src, pc)?;
        let mask = if width == 4 {
            u32::MAX as u64
        } else {
            u64::MAX
        };
        let (next, output) = match instruction.immediate {
            operation if operation == i32::from(BPF_ADD) => {
                (previous.wrapping_add(operand) & mask, None)
            }
            operation if operation == i32::from(BPF_ADD) | BPF_FETCH => {
                (previous.wrapping_add(operand) & mask, Some(instruction.src))
            }
            operation if operation == i32::from(BPF_AND) => {
                (previous & operand & mask, None)
            }
            operation if operation == i32::from(BPF_AND) | BPF_FETCH => {
                (previous & operand & mask, Some(instruction.src))
            }
            operation if operation == i32::from(isa::BPF_OR) => {
                (previous | operand & mask, None)
            }
            operation if operation == i32::from(isa::BPF_OR) | BPF_FETCH => {
                (previous | operand & mask, Some(instruction.src))
            }
            operation if operation == i32::from(BPF_XOR) => {
                (previous ^ operand & mask, None)
            }
            operation if operation == i32::from(BPF_XOR) | BPF_FETCH => {
                (previous ^ operand & mask, Some(instruction.src))
            }
            BPF_XCHG => (operand & mask, Some(instruction.src)),
            BPF_CMPXCHG => {
                let expected = self.read(0, pc)? & mask;
                (
                    if previous == expected {
                        operand & mask
                    } else {
                        previous
                    },
                    Some(0),
                )
            }
            _ => {
                return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
            }
        };
        self.write_location(&location, next, width);
        if let Some(output) = output {
            self.write(output, previous, pc)?;
        }
        self.pc = pc + 1;
        Ok(())
    }

    fn load_immediate(
        &mut self,
        instruction: Instruction,
        pc: usize,
    ) -> Result<()> {
        let high = decode(self.code, pc + 1, self.block)?;
        if instruction.src != 0
            || instruction.offset != 0
            || instruction.dst >= 10
            || high.code != 0
            || high.dst != 0
            || high.src != 0
            || high.offset != 0
        {
            return Err(self.error(ErrorKind::UnsupportedInstruction, pc));
        }
        let value = u64::from(instruction.immediate as u32)
            | (u64::from(high.immediate as u32) << 32);
        self.write(instruction.dst, value, pc)?;
        self.pc = pc + 2;
        Ok(())
    }

    fn guest_load(&self, address: u64, width: usize, pc: usize) -> Result<u64> {
        let range = guest_range(
            address,
            width,
            self.context.memory.len(),
            self.block,
            pc,
        )?;
        Ok(isa::read_bytes(&self.context.memory.as_slice()[range]))
    }

    fn guest_store(
        &mut self,
        address: u64,
        width: usize,
        value: u64,
        pc: usize,
    ) -> Result<()> {
        let range = guest_range(
            address,
            width,
            self.context.memory.len(),
            self.block,
            pc,
        )?;
        self.context.memory.as_mut_slice()[range]
            .copy_from_slice(&value.to_le_bytes()[..width]);
        Ok(())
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

    fn read(&self, register: u8, pc: usize) -> Result<u64> {
        let register = usize::from(register);
        if register >= NUM_REGISTERS || !self.initialized[register] {
            return Err(self.error(ErrorKind::InvalidArgument, pc));
        }
        Ok(self.registers[register])
    }

    fn write(&mut self, register: u8, value: u64, pc: usize) -> Result<()> {
        let register = usize::from(register);
        if register >= 10 {
            return Err(self.error(ErrorKind::InvalidArgument, pc));
        }
        self.registers[register] = value;
        self.initialized[register] = true;
        Ok(())
    }

    fn memory_location(
        &self,
        base: u64,
        offset: i16,
        width: usize,
        pc: usize,
    ) -> Result<MemoryLocation> {
        let address = base
            .checked_add_signed(i64::from(offset))
            .ok_or_else(|| self.error(ErrorKind::MemoryOutOfBounds, pc))?;
        let end = address
            .checked_add(width as u64)
            .ok_or_else(|| self.error(ErrorKind::MemoryOutOfBounds, pc))?;
        let stack_start = STACK_BASE - STACK_STORAGE_BYTES as u64;
        if address >= stack_start && end <= STACK_BASE {
            let start = (address - stack_start) as usize;
            return Ok(MemoryLocation::Stack(start..start + width));
        }
        let guest_end = GUEST_BASE + self.input_len as u64;
        if self.conformance && address >= GUEST_BASE && end <= guest_end {
            let start = (address - GUEST_BASE) as usize;
            return Ok(MemoryLocation::Guest(start..start + width));
        }
        Err(self.error(ErrorKind::MemoryOutOfBounds, pc))
    }

    fn read_location(
        &self,
        location: &MemoryLocation,
        pc: usize,
    ) -> Result<u64> {
        match location {
            MemoryLocation::Guest(range) => Ok(isa::read_bytes(
                &self.context.memory.as_slice()[range.clone()],
            )),
            MemoryLocation::Stack(range) => {
                if self.stack_initialized[range.clone()]
                    .iter()
                    .any(|initialized| !initialized)
                {
                    return Err(self.error(ErrorKind::MemoryOutOfBounds, pc));
                }
                Ok(isa::read_bytes(&self.stack[range.clone()]))
            }
        }
    }

    fn write_location(
        &mut self,
        location: &MemoryLocation,
        value: u64,
        width: usize,
    ) {
        let bytes = &value.to_le_bytes()[..width];
        match location {
            MemoryLocation::Guest(range) => {
                self.context.memory.as_mut_slice()[range.clone()]
                    .copy_from_slice(bytes);
            }
            MemoryLocation::Stack(range) => {
                self.stack[range.clone()].copy_from_slice(bytes);
                self.stack_initialized[range.clone()].fill(true);
            }
        }
    }

    fn error(&self, kind: ErrorKind, pc: usize) -> Error {
        Error::new(kind, u32::MAX, pc as u32)
    }
}

fn decode(code: &[u8], pc: usize, block: u32) -> Result<Instruction> {
    let start = pc
        .checked_mul(INSTRUCTION_BYTES)
        .filter(|&start| start + INSTRUCTION_BYTES <= code.len())
        .ok_or_else(|| Error::new(ErrorKind::Trap, u32::MAX, block))?;
    let registers = code[start + 1];
    Ok(Instruction {
        code: code[start],
        dst: registers & 0x0f,
        immediate: i32::from_le_bytes(
            code[start + 4..start + 8].try_into().unwrap(),
        ),
        offset: i16::from_le_bytes(
            code[start + 2..start + 4].try_into().unwrap(),
        ),
        src: registers >> 4,
    })
}

fn guest_range(
    address: u64,
    width: usize,
    memory_len: usize,
    block: u32,
    pc: usize,
) -> Result<core::ops::Range<usize>> {
    let start = usize::try_from(address).map_err(|_| {
        Error::new(ErrorKind::MemoryOutOfBounds, block, pc as u32)
    })?;
    let end = start
        .checked_add(width)
        .filter(|&end| end <= memory_len)
        .ok_or_else(|| {
            Error::new(ErrorKind::MemoryOutOfBounds, block, pc as u32)
        })?;
    Ok(start..end)
}

fn helper_width(offset: i16) -> Option<usize> {
    usize::try_from(offset)
        .ok()
        .filter(|width| matches!(width, 1 | 2 | 4 | 8))
}

fn immediate(value: i32, bits: u8) -> u64 {
    if bits == 32 {
        u64::from(value as u32)
    } else {
        value as i64 as u64
    }
}

pub(super) fn validate_code(code: &[u8], block: u32) -> Result<usize> {
    let instructions = code.len() / INSTRUCTION_BYTES;
    if code.is_empty()
        || !code.len().is_multiple_of(INSTRUCTION_BYTES)
        || instructions > MAX_INSTRUCTIONS
    {
        return Err(Error::new(
            ErrorKind::UnsupportedInstruction,
            u32::MAX,
            block,
        ));
    }
    Ok(instructions)
}

#[cfg(test)]
mod tests {
    use super::Machine;
    use crate::{ErrorKind, LinearMemory, RegionContext, UnsupportedHost};

    #[test]
    fn exposes_only_the_exact_fixed_input_length() {
        let code = [
            0xbf, 0x20, 0, 0, 0, 0, 0, 0, // mov r0, r2
            0x95, 0, 0, 0, 0, 0, 0, 0, // exit
        ];
        let mut memory = LinearMemory::new(1).unwrap();
        let mut host = UnsupportedHost;
        let result = Machine::conformance(
            &code,
            RegionContext {
                host: &mut host,
                memory: &mut memory,
            },
            0,
            9,
        )
        .unwrap()
        .run();
        assert_eq!(result, Ok(9));
    }

    #[test]
    fn rejects_access_past_the_fixed_input_window() {
        let code = [
            0x71, 0x10, 1, 0, 0, 0, 0, 0, // ldx byte r0, [r1 + 1]
            0x95, 0, 0, 0, 0, 0, 0, 0, // exit
        ];
        let mut memory = LinearMemory::new(1).unwrap();
        let mut host = UnsupportedHost;
        let error = Machine::conformance(
            &code,
            RegionContext {
                host: &mut host,
                memory: &mut memory,
            },
            0,
            1,
        )
        .unwrap()
        .run()
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MemoryOutOfBounds);
    }
}
