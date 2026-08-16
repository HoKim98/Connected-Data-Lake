use super::{
    EXTENDED_BASE, ErrorKind, FixedMemory, Instruction, PortableHost, Result,
    state::{Machine, POINTER_BYTES, failure},
};

impl<'a, M, H> Machine<'a, M, H>
where
    M: FixedMemory,
    H: PortableHost,
{
    pub(super) fn memory(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let local = (instruction.opcode - 128) % 10;
        let len = [1, 1, 2, 2, 4, 8, 1, 2, 4, 8][local as usize];
        let address = self.address(instruction, len, function)?;
        let register = instruction.regs[0];
        if local < 6 {
            let value = self.memory.load_little(
                address,
                len,
                function,
                instruction.pc,
            )?;
            match local {
                0 | 2 | 4 => self.set32(register, value as u32),
                1 => self.set32(register, (value as u8 as i8 as i32) as u32),
                3 => self.set32(register, (value as u16 as i16 as i32) as u32),
                5 => self.set64(register, value),
                _ => unreachable!(),
            }
        } else {
            self.memory.store_little(
                address,
                len,
                self.get64(register),
                function,
                instruction.pc,
            )?;
        }
        Ok(())
    }

    fn address(
        &self,
        instruction: &Instruction,
        len: usize,
        function: u32,
    ) -> Result<u64> {
        match instruction.opcode {
            128..=147 => {
                let base = self.get64(instruction.regs[1]);
                if instruction.opcode >= 138 && base == 0 {
                    return Err(failure(
                        ErrorKind::MemoryOutOfBounds,
                        function,
                        instruction.pc,
                    ));
                }
                add_signed(base, instruction.immediate).ok_or_else(|| {
                    failure(
                        ErrorKind::MemoryOutOfBounds,
                        function,
                        instruction.pc,
                    )
                })
            }
            148..=157 => {
                let bits = instruction.aux;
                let bound = self.get64(((bits >> 21) & 0x1f) as u8);
                let wasm = u64::from(self.get32(((bits >> 16) & 0x1f) as u8));
                let offset = u64::from(bits as u16);
                let address = wasm.checked_add(offset).ok_or_else(|| {
                    failure(
                        ErrorKind::MemoryOutOfBounds,
                        function,
                        instruction.pc,
                    )
                })?;
                checked_bound(address, len, bound, function, instruction.pc)?;
                Ok(address)
            }
            158..=167 => {
                let bits = instruction.aux;
                let bound_address = self.get64(((bits >> 21) & 0x1f) as u8);
                let bound_offset = u64::from((bits >> 8) as u8);
                let bound_address = bound_address
                    .checked_add(bound_offset)
                    .ok_or_else(|| {
                        failure(
                            ErrorKind::MemoryOutOfBounds,
                            function,
                            instruction.pc,
                        )
                    })?;
                let bound = self.memory.load_little(
                    bound_address,
                    POINTER_BYTES,
                    function,
                    instruction.pc,
                )?;
                let wasm = u64::from(self.get32(((bits >> 16) & 0x1f) as u8));
                let address = wasm
                    .checked_add(u64::from(bits as u8))
                    .ok_or_else(|| {
                        failure(
                            ErrorKind::MemoryOutOfBounds,
                            function,
                            instruction.pc,
                        )
                    })?;
                checked_bound(address, len, bound, function, instruction.pc)?;
                Ok(address)
            }
            _ => {
                Err(failure(ErrorKind::InvalidModule, function, instruction.pc))
            }
        }
    }

    pub(super) fn extended_o32(
        &mut self,
        instruction: &Instruction,
        function: u32,
    ) -> Result<()> {
        let operation = instruction.opcode - EXTENDED_BASE;
        let len = match operation {
            13 | 14 | 17 => 2,
            15 | 18 => 4,
            16 | 19 | 25 | 27 => 8,
            _ => unreachable!(),
        };
        let address =
            add_signed(self.get64(instruction.regs[1]), instruction.immediate)
                .ok_or_else(|| {
                    failure(
                        ErrorKind::MemoryOutOfBounds,
                        function,
                        instruction.pc,
                    )
                })?;
        match operation {
            13..=16 => {
                let value = self.memory.load_big(
                    address,
                    len,
                    function,
                    instruction.pc,
                )?;
                match operation {
                    13 => self.set32(instruction.regs[0], value as u32),
                    14 => self.set32(
                        instruction.regs[0],
                        (value as u16 as i16 as i32) as u32,
                    ),
                    15 => self.set32(instruction.regs[0], value as u32),
                    16 => self.set64(instruction.regs[0], value),
                    _ => unreachable!(),
                }
            }
            17..=19 => self.memory.store_big(
                address,
                len,
                self.get64(instruction.regs[0]),
                function,
                instruction.pc,
            )?,
            25 => {
                self.floating[usize::from(instruction.regs[0])] =
                    self.memory.load_little(
                        address,
                        len,
                        function,
                        instruction.pc,
                    )?;
            }
            27 => self.memory.store_little(
                address,
                len,
                self.floating[usize::from(instruction.regs[0])],
                function,
                instruction.pc,
            )?,
            _ => unreachable!(),
        }
        Ok(())
    }
}

fn checked_bound(
    address: u64,
    len: usize,
    bound: u64,
    function: u32,
    pc: u32,
) -> Result<()> {
    let end = address
        .checked_add(len as u64)
        .filter(|end| *end <= bound)
        .ok_or_else(|| failure(ErrorKind::MemoryOutOfBounds, function, pc))?;
    let _ = end;
    Ok(())
}

fn add_signed(value: u64, offset: i64) -> Option<u64> {
    u64::try_from(i128::from(value) + i128::from(offset)).ok()
}
