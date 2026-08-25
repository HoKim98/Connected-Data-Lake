use crate::error::{Error, ErrorKind, Result};

use crate::performance::feriver::{
    FeriverProgram, RV32_MEMORY_BYTES, Rv32State,
};

/// Function-accurate RV32I reference model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FunctionalIss {
    halted: bool,
    memory: [u8; RV32_MEMORY_BYTES],
    retired: u64,
    state: Rv32State,
}

impl FunctionalIss {
    pub(crate) fn new(program: &FeriverProgram) -> Self {
        Self {
            halted: false,
            memory: *program.initial_memory(),
            retired: 0,
            state: Rv32State::ZERO,
        }
    }

    #[inline]
    pub(crate) const fn halted(&self) -> bool {
        self.halted
    }

    #[inline]
    pub(crate) const fn memory(&self) -> &[u8; RV32_MEMORY_BYTES] {
        &self.memory
    }

    #[inline]
    pub(crate) const fn retired(&self) -> u64 {
        self.retired
    }

    #[inline]
    pub(crate) const fn state(&self) -> Rv32State {
        self.state
    }

    pub(crate) fn step(&mut self, program: &FeriverProgram) -> Result<u32> {
        if self.halted {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
        let pc = self.state.pc();
        let instruction = program
            .instruction(pc)
            .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
        let opcode = instruction & 0x7f;
        let rd = register(instruction, 7);
        let rs1 = register(instruction, 15);
        let rs2 = register(instruction, 20);
        let lhs = self.state.read(rs1);
        let rhs = self.state.read(rs2);
        let mut next_pc = pc.wrapping_add(4);
        let mut write = None;

        match opcode {
            0x03 => {
                let address = lhs.wrapping_add(immediate_i(instruction));
                let value = match (instruction >> 12) & 7 {
                    0x0 => self.load_u8(address)? as i8 as i32 as u32,
                    0x1 => self.load_u16(address)? as i16 as i32 as u32,
                    0x2 => self.load_u32(address)?,
                    0x4 => u32::from(self.load_u8(address)?),
                    0x5 => u32::from(self.load_u16(address)?),
                    _ => return Err(unsupported()),
                };
                write = Some((rd, value));
            }
            0x13 => {
                let immediate = immediate_i(instruction);
                let funct3 = (instruction >> 12) & 7;
                let value = match funct3 {
                    0x0 => lhs.wrapping_add(immediate),
                    0x1 if instruction >> 25 == 0 => {
                        lhs.wrapping_shl(immediate & 31)
                    }
                    0x2 => u32::from((lhs as i32) < (immediate as i32)),
                    0x3 => u32::from(lhs < immediate),
                    0x4 => lhs ^ immediate,
                    0x5 if instruction >> 25 == 0 => lhs >> (immediate & 31),
                    0x5 if instruction >> 25 == 0x20 => {
                        ((lhs as i32) >> (immediate & 31)) as u32
                    }
                    0x6 => lhs | immediate,
                    0x7 => lhs & immediate,
                    _ => return Err(unsupported()),
                };
                write = Some((rd, value));
            }
            0x17 => {
                write = Some((rd, pc.wrapping_add(instruction & 0xffff_f000)))
            }
            0x23 => {
                let address = lhs.wrapping_add(immediate_s(instruction));
                match (instruction >> 12) & 7 {
                    0x0 => self.store(address, &rhs.to_le_bytes()[..1])?,
                    0x1 => self.store(address, &rhs.to_le_bytes()[..2])?,
                    0x2 => self.store(address, &rhs.to_le_bytes())?,
                    _ => return Err(unsupported()),
                }
            }
            0x33 => {
                let funct3 = (instruction >> 12) & 7;
                let funct7 = instruction >> 25;
                let value = match (funct7, funct3) {
                    (0x00, 0x0) => lhs.wrapping_add(rhs),
                    (0x20, 0x0) => lhs.wrapping_sub(rhs),
                    (0x00, 0x1) => lhs.wrapping_shl(rhs & 31),
                    (0x00, 0x2) => u32::from((lhs as i32) < (rhs as i32)),
                    (0x00, 0x3) => u32::from(lhs < rhs),
                    (0x00, 0x4) => lhs ^ rhs,
                    (0x00, 0x5) => lhs >> (rhs & 31),
                    (0x20, 0x5) => ((lhs as i32) >> (rhs & 31)) as u32,
                    (0x00, 0x6) => lhs | rhs,
                    (0x00, 0x7) => lhs & rhs,
                    _ => return Err(unsupported()),
                };
                write = Some((rd, value));
            }
            0x37 => write = Some((rd, instruction & 0xffff_f000)),
            0x63 => {
                let taken = match (instruction >> 12) & 7 {
                    0x0 => lhs == rhs,
                    0x1 => lhs != rhs,
                    0x4 => (lhs as i32) < (rhs as i32),
                    0x5 => (lhs as i32) >= (rhs as i32),
                    0x6 => lhs < rhs,
                    0x7 => lhs >= rhs,
                    _ => return Err(unsupported()),
                };
                if taken {
                    next_pc = pc.wrapping_add(immediate_b(instruction));
                }
            }
            0x67 if (instruction >> 12) & 7 == 0 => {
                write = Some((rd, next_pc));
                next_pc = lhs.wrapping_add(immediate_i(instruction)) & !1;
            }
            0x6f => {
                write = Some((rd, next_pc));
                next_pc = pc.wrapping_add(immediate_j(instruction));
            }
            0x73 if instruction == 0x0010_0073 => self.halted = true,
            _ => return Err(unsupported()),
        }

        if let Some((register, value)) = write {
            self.state.write(register, value);
        }
        self.state.set_pc(next_pc);
        self.retired = self
            .retired
            .checked_add(1)
            .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        Ok(instruction)
    }

    fn load_u8(&self, address: u32) -> Result<u8> {
        self.memory
            .get(address as usize)
            .copied()
            .ok_or(Error::new(ErrorKind::InvalidMemory))
    }

    fn load_u16(&self, address: u32) -> Result<u16> {
        let bytes = self.range::<2>(address)?;
        Ok(u16::from_le_bytes(bytes))
    }

    fn load_u32(&self, address: u32) -> Result<u32> {
        let bytes = self.range::<4>(address)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn range<const N: usize>(&self, address: u32) -> Result<[u8; N]> {
        if address as usize & (N - 1) != 0 {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        self.memory
            .get(address as usize..address as usize + N)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(Error::new(ErrorKind::InvalidMemory))
    }

    fn store(&mut self, address: u32, value: &[u8]) -> Result<()> {
        if value.len() > 1 && address as usize & (value.len() - 1) != 0 {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let target = self
            .memory
            .get_mut(address as usize..address as usize + value.len())
            .ok_or(Error::new(ErrorKind::InvalidMemory))?;
        target.copy_from_slice(value);
        Ok(())
    }
}

#[inline]
const fn immediate_b(instruction: u32) -> u32 {
    sign_extend(
        ((instruction >> 31) & 1) << 12
            | ((instruction >> 7) & 1) << 11
            | ((instruction >> 25) & 0x3f) << 5
            | ((instruction >> 8) & 0xf) << 1,
        13,
    )
}

#[inline]
const fn immediate_i(instruction: u32) -> u32 {
    sign_extend(instruction >> 20, 12)
}

#[inline]
const fn immediate_j(instruction: u32) -> u32 {
    sign_extend(
        ((instruction >> 31) & 1) << 20
            | ((instruction >> 12) & 0xff) << 12
            | ((instruction >> 20) & 1) << 11
            | ((instruction >> 21) & 0x3ff) << 1,
        21,
    )
}

#[inline]
const fn immediate_s(instruction: u32) -> u32 {
    sign_extend(
        ((instruction >> 25) & 0x7f) << 5 | (instruction >> 7) & 0x1f,
        12,
    )
}

#[inline]
const fn register(instruction: u32, shift: u32) -> u8 {
    ((instruction >> shift) & 0x1f) as u8
}

#[inline]
const fn sign_extend(value: u32, bits: u32) -> u32 {
    ((value << (32 - bits)) as i32 >> (32 - bits)) as u32
}

#[inline]
const fn unsupported() -> Error {
    Error::new(ErrorKind::UnsupportedOpcode)
}
