use super::{
    ErrorKind, FixedMemory, Instruction, PORTABLE_STACK_BASE,
    PORTABLE_STACK_BYTES, PortableHost, Result,
    state::{Machine, POINTER_BYTES, STACK_POINTER, failure},
};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    #[inline]
    pub(super) fn push_frame(&mut self, function: u32, pc: u32) -> Result<()> {
        self.push(u64::from(self.lr), function, pc)?;
        self.push(self.fp, function, pc)?;
        self.fp = self.registers[STACK_POINTER];
        Ok(())
    }

    #[inline]
    pub(super) fn pop_frame(&mut self, function: u32, pc: u32) -> Result<()> {
        self.set_sp(self.fp, function, pc)?;
        self.fp = self.pop(function, pc)?;
        self.lr = u32::try_from(self.pop(function, pc)?)
            .map_err(|_| failure(ErrorKind::InvalidModule, function, pc))?;
        Ok(())
    }

    pub(super) fn push_frame_save(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let amount = instruction.immediate as u64;
        let full = amount.checked_add((2 * POINTER_BYTES) as u64).ok_or_else(
            || failure(ErrorKind::NumericOverflow, function, instruction.pc),
        )?;
        let old_sp = self.registers[STACK_POINTER];
        let new_sp = old_sp.checked_sub(full).ok_or_else(|| {
            failure(ErrorKind::MemoryOutOfBounds, function, instruction.pc)
        })?;
        self.set_sp(new_sp, function, instruction.pc)?;
        self.memory.store_little(
            old_sp - POINTER_BYTES as u64,
            POINTER_BYTES,
            u64::from(self.lr),
            function,
            instruction.pc,
        )?;
        self.memory.store_little(
            old_sp - (2 * POINTER_BYTES) as u64,
            POINTER_BYTES,
            self.fp,
            function,
            instruction.pc,
        )?;
        self.fp = new_sp + amount;
        let mut offset = amount;
        for bit in 0..16 {
            if instruction.aux & (1 << bit) == 0 {
                continue;
            }
            offset = offset.checked_sub(8).ok_or_else(|| {
                failure(ErrorKind::InvalidModule, function, instruction.pc)
            })?;
            self.memory.store_little(
                new_sp + offset,
                8,
                self.registers[16 + bit],
                function,
                instruction.pc,
            )?;
        }
        Ok(())
    }

    pub(super) fn pop_frame_restore(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let mut offset = instruction.immediate as u64;
        for bit in 0..16 {
            if instruction.aux & (1 << bit) == 0 {
                continue;
            }
            offset = offset.checked_sub(8).ok_or_else(|| {
                failure(ErrorKind::InvalidModule, function, instruction.pc)
            })?;
            self.registers[16 + bit] = self.memory.load_little(
                self.registers[STACK_POINTER] + offset,
                8,
                function,
                instruction.pc,
            )?;
        }
        self.pop_frame(function, instruction.pc)
    }

    pub(super) fn stack_alloc(
        &mut self,
        amount: u32,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        let sp = self.registers[STACK_POINTER]
            .checked_sub(u64::from(amount))
            .ok_or_else(|| {
                failure(ErrorKind::MemoryOutOfBounds, function, pc)
            })?;
        self.set_sp(sp, function, pc)
    }

    pub(super) fn stack_free(
        &mut self,
        amount: u32,
        function: u32,
        pc: u32,
    ) -> Result<()> {
        let sp = self.registers[STACK_POINTER]
            .checked_add(u64::from(amount))
            .ok_or_else(|| {
                failure(ErrorKind::MemoryOutOfBounds, function, pc)
            })?;
        self.set_sp(sp, function, pc)
    }

    #[inline]
    fn pop(&mut self, function: u32, pc: u32) -> Result<u64> {
        let sp = self.registers[STACK_POINTER];
        let value = self.memory.load_little(sp, POINTER_BYTES, function, pc)?;
        self.set_sp(sp + POINTER_BYTES as u64, function, pc)?;
        Ok(value)
    }

    fn push(&mut self, value: u64, function: u32, pc: u32) -> Result<()> {
        let sp = self.registers[STACK_POINTER]
            .checked_sub(POINTER_BYTES as u64)
            .ok_or_else(|| {
                failure(ErrorKind::MemoryOutOfBounds, function, pc)
            })?;
        self.set_sp(sp, function, pc)?;
        self.memory
            .store_little(sp, POINTER_BYTES, value, function, pc)
    }

    fn set_sp(&mut self, sp: u64, function: u32, pc: u32) -> Result<()> {
        let end = PORTABLE_STACK_BASE + PORTABLE_STACK_BYTES as u64;
        if !(PORTABLE_STACK_BASE..=end).contains(&sp) {
            return Err(failure(ErrorKind::MemoryOutOfBounds, function, pc));
        }
        self.registers[STACK_POINTER] = sp;
        Ok(())
    }
}
