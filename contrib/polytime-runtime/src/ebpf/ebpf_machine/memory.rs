use crate::{
    ebpf::{
        ebpf_machine::{
            model::{
                GUEST_BASE, Machine, STACK_BASE, STACK_BYTES,
                STACK_STORAGE_BYTES,
            },
            validation::decode,
        },
        isa::{
            self, BPF_ADD, BPF_AND, BPF_ATOMIC, BPF_CMPXCHG, BPF_FETCH,
            BPF_LDX, BPF_MEM, BPF_MEMSX, BPF_ST, BPF_STX, BPF_XCHG, BPF_XOR,
            Instruction,
        },
    },
    error::{ErrorKind, Result},
};

#[derive(Clone)]
enum MemoryLocation {
    Guest(::core::ops::Range<usize>),
    Stack(::core::ops::Range<usize>),
}

impl<'code, 'context> Machine<'code, 'context> {
    pub(super) fn load(
        &mut self,
        instruction: Instruction,
        pc: usize,
    ) -> Result<()> {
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

    pub(super) fn store_immediate(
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
            pc,
        )?;
        self.pc = pc + 1;
        Ok(())
    }

    pub(super) fn store(
        &mut self,
        instruction: Instruction,
        pc: usize,
    ) -> Result<()> {
        if instruction.code & 0xe0 == BPF_ATOMIC {
            return self.atomic(instruction, pc);
        }
        let width = isa::memory_width(instruction.code, BPF_STX | BPF_MEM)
            .ok_or_else(|| self.error(ErrorKind::UnsupportedInstruction, pc))?;
        let base = self.read(instruction.dst, pc)?;
        let value = self.read(instruction.src, pc)?;
        let location =
            self.memory_location(base, instruction.offset, width, pc)?;
        self.write_location(&location, value, width, pc)?;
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
        self.write_location(&location, next, width, pc)?;
        if let Some(output) = output {
            self.write(output, previous, pc)?;
        }
        self.pc = pc + 1;
        Ok(())
    }

    pub(super) fn load_immediate(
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
        let frame_end = self.registers[10];
        let frame_start = frame_end
            .checked_sub(STACK_BYTES as u64)
            .ok_or_else(|| self.error(ErrorKind::MemoryOutOfBounds, pc))?;
        if address >= frame_start && end <= frame_end {
            let storage_start = STACK_BASE - STACK_STORAGE_BYTES as u64;
            let start = (address - storage_start) as usize;
            return Ok(MemoryLocation::Stack(start..start + width));
        }
        let guest_end = GUEST_BASE + self.input_len as u64;
        if self.conformance && address >= GUEST_BASE && end <= guest_end {
            let start = (address - GUEST_BASE) as usize;
            return Ok(MemoryLocation::Guest(start..start + width));
        }
        Err(self.error(ErrorKind::MemoryOutOfBounds, pc))
    }

    /// Reads the bytes one placed access names.
    ///
    /// The range came from [`Self::memory_location`], which admitted it
    /// against the same bounds; it is looked up rather than indexed anyway,
    /// because a range that outran its region is an out-of-bounds access and
    /// this is the layer that reports one.
    fn read_location(
        &self,
        location: &MemoryLocation,
        pc: usize,
    ) -> Result<u64> {
        let bytes = match location {
            MemoryLocation::Guest(range) => self
                .context
                .memory
                .as_slice()
                .get(range.clone())
                .ok_or_else(|| {
                    self.error(ErrorKind::MemoryOutOfBounds, pc)
                })?,
            MemoryLocation::Stack(range) => {
                if self
                    .stack_initialized
                    .get(range.clone())
                    .ok_or_else(|| {
                        self.error(ErrorKind::MemoryOutOfBounds, pc)
                    })?
                    .iter()
                    .any(|initialized| !initialized)
                {
                    return Err(self.error(ErrorKind::MemoryOutOfBounds, pc));
                }
                self.stack.get(range.clone()).ok_or_else(|| {
                    self.error(ErrorKind::MemoryOutOfBounds, pc)
                })?
            }
        };
        isa::read_bytes(bytes)
            .ok_or_else(|| self.error(ErrorKind::MemoryOutOfBounds, pc))
    }

    /// Writes the low `width` bytes of a value at one placed access.
    ///
    /// Answers a result for the same reason [`Self::read_location`] does: a
    /// width or a range the region cannot hold is an out-of-bounds access,
    /// and a store that silently wrote nothing would leave the guest reading
    /// a stale cell it believes it just filled.
    fn write_location(
        &mut self,
        location: &MemoryLocation,
        value: u64,
        width: usize,
        pc: usize,
    ) -> Result<()> {
        let encoded = value.to_le_bytes();
        let bytes = encoded
            .get(..width)
            .ok_or_else(|| self.error(ErrorKind::MemoryOutOfBounds, pc))?;
        match location {
            MemoryLocation::Guest(range) => {
                let slot = self
                    .context
                    .memory
                    .as_mut_slice()
                    .get_mut(range.clone())
                    .ok_or_else(|| {
                        Machine::fault(ErrorKind::MemoryOutOfBounds, pc)
                    })?;
                if slot.len() != bytes.len() {
                    return Err(self.error(ErrorKind::MemoryOutOfBounds, pc));
                }
                slot.copy_from_slice(bytes);
            }
            MemoryLocation::Stack(range) => {
                let slot =
                    self.stack.get_mut(range.clone()).ok_or_else(|| {
                        Machine::fault(ErrorKind::MemoryOutOfBounds, pc)
                    })?;
                if slot.len() != bytes.len() {
                    return Err(self.error(ErrorKind::MemoryOutOfBounds, pc));
                }
                slot.copy_from_slice(bytes);
                self.stack_initialized
                    .get_mut(range.clone())
                    .ok_or_else(|| {
                        Machine::fault(ErrorKind::MemoryOutOfBounds, pc)
                    })?
                    .fill(true);
            }
        }
        Ok(())
    }
}
