use crate::error::{Error, ErrorKind, Result};

use crate::performance::feriver::{
    FeriverProgram, RV32_MEMORY_BYTES, Rv32State,
};

/// Dependency-free RTL-style RV32I fetch/decode/execute state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RtlMachine {
    cycles: u64,
    decoded: Decoded,
    halted: bool,
    instruction: u32,
    instruction_pc: u32,
    memory: [u8; RV32_MEMORY_BYTES],
    memory_address: u32,
    next_pc: u32,
    phase: Phase,
    retired: u64,
    state: Rv32State,
    store_value: u32,
    will_halt: bool,
    write_register: u8,
    write_value: u32,
}

impl RtlMachine {
    pub(crate) fn new(program: &FeriverProgram) -> Self {
        Self {
            cycles: 0,
            decoded: Decoded::EMPTY,
            halted: false,
            instruction: 0,
            instruction_pc: 0,
            memory: *program.initial_memory(),
            memory_address: 0,
            next_pc: 0,
            phase: Phase::Fetch,
            retired: 0,
            state: Rv32State::ZERO,
            store_value: 0,
            will_halt: false,
            write_register: 0,
            write_value: 0,
        }
    }

    #[inline]
    pub(crate) const fn cycles(&self) -> u64 {
        self.cycles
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

    /// Injects one monitored DUT register fault after retirement.
    #[inline]
    pub(crate) fn inject_monitor_fault(&mut self) {
        self.state.write(31, self.state.read(31) ^ 1);
    }

    /// Continues fail-through verification from the reference checkpoint.
    #[inline]
    pub(crate) fn synchronize(&mut self, state: Rv32State) {
        self.state = state;
    }

    /// Advances the explicit hardware phases until one instruction retires.
    pub(crate) fn retire(&mut self, program: &FeriverProgram) -> Result<u32> {
        if self.halted {
            return Err(Error::new(ErrorKind::InvalidControlFlow));
        }
        loop {
            self.cycles = self
                .cycles
                .checked_add(1)
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            match self.phase {
                Phase::Fetch => {
                    self.instruction_pc = self.state.pc();
                    self.instruction = program
                        .instruction(self.instruction_pc)
                        .ok_or(Error::new(ErrorKind::InvalidControlFlow))?;
                    self.phase = Phase::Decode;
                }
                Phase::Decode => {
                    self.decoded = decode(self.instruction, &self.state)?;
                    self.phase = Phase::Execute;
                }
                Phase::Execute => self.execute()?,
                Phase::Memory => self.access_memory()?,
                Phase::Writeback => {
                    self.state.write(self.write_register, self.write_value);
                    self.state.set_pc(self.next_pc);
                    self.halted = self.will_halt;
                    self.phase = if self.halted {
                        Phase::Halt
                    } else {
                        Phase::Fetch
                    };
                    self.retired = self
                        .retired
                        .checked_add(1)
                        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
                    return Ok(self.instruction);
                }
                Phase::Halt => {
                    return Err(Error::new(ErrorKind::InvalidControlFlow));
                }
            }
        }
    }

    fn execute(&mut self) -> Result<()> {
        self.next_pc = self.instruction_pc.wrapping_add(4);
        self.memory_address = 0;
        self.store_value = self.decoded.rhs;
        self.will_halt = false;
        self.write_register = 0;
        self.write_value = 0;
        match self.decoded.control {
            Control::Alu(operation) => {
                self.write_register = self.decoded.rd;
                self.write_value =
                    operation.evaluate(self.decoded.lhs, self.decoded.operand);
                self.phase = Phase::Writeback;
            }
            Control::Auipc => {
                self.write_register = self.decoded.rd;
                self.write_value =
                    self.instruction_pc.wrapping_add(self.decoded.immediate);
                self.phase = Phase::Writeback;
            }
            Control::Branch(condition) => {
                if condition.taken(self.decoded.lhs, self.decoded.rhs) {
                    self.next_pc = self
                        .instruction_pc
                        .wrapping_add(self.decoded.immediate);
                }
                self.phase = Phase::Writeback;
            }
            Control::Break => {
                self.will_halt = true;
                self.phase = Phase::Writeback;
            }
            Control::Jal => {
                self.write_register = self.decoded.rd;
                self.write_value = self.next_pc;
                self.next_pc =
                    self.instruction_pc.wrapping_add(self.decoded.immediate);
                self.phase = Phase::Writeback;
            }
            Control::Jalr => {
                self.write_register = self.decoded.rd;
                self.write_value = self.next_pc;
                self.next_pc =
                    self.decoded.lhs.wrapping_add(self.decoded.immediate) & !1;
                self.phase = Phase::Writeback;
            }
            Control::Load(_) | Control::Store(_) => {
                self.memory_address =
                    self.decoded.lhs.wrapping_add(self.decoded.immediate);
                self.phase = Phase::Memory;
            }
            Control::Lui => {
                self.write_register = self.decoded.rd;
                self.write_value = self.decoded.immediate;
                self.phase = Phase::Writeback;
            }
        }
        Ok(())
    }

    fn access_memory(&mut self) -> Result<()> {
        match self.decoded.control {
            Control::Load(load) => {
                self.write_register = self.decoded.rd;
                self.write_value = self.read(load)?;
            }
            Control::Store(width) => self.write(width)?,
            _ => return Err(Error::new(ErrorKind::InvalidControlFlow)),
        }
        self.phase = Phase::Writeback;
        Ok(())
    }

    fn read(&self, load: Load) -> Result<u32> {
        let address = self.memory_address as usize;
        let width = load.width.bytes();
        if width > 1 && address & (width - 1) != 0 {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let bytes = self
            .memory
            .get(address..address + width)
            .ok_or(Error::new(ErrorKind::InvalidMemory))?;
        let mut value = 0_u32;
        for (shift, byte) in bytes.iter().copied().enumerate() {
            value |= u32::from(byte) << (shift * 8);
        }
        if load.signed {
            let shift = 32 - width as u32 * 8;
            value = ((value << shift) as i32 >> shift) as u32;
        }
        Ok(value)
    }

    fn write(&mut self, width: Width) -> Result<()> {
        let address = self.memory_address as usize;
        let width = width.bytes();
        if width > 1 && address & (width - 1) != 0 {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        let target = self
            .memory
            .get_mut(address..address + width)
            .ok_or(Error::new(ErrorKind::InvalidMemory))?;
        for (shift, byte) in target.iter_mut().enumerate() {
            *byte = (self.store_value >> (shift * 8)) as u8;
        }
        Ok(())
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Phase {
    Decode,
    Execute,
    Fetch,
    Halt,
    Memory,
    Writeback,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Decoded {
    control: Control,
    immediate: u32,
    lhs: u32,
    operand: u32,
    rd: u8,
    rhs: u32,
}

impl Decoded {
    const EMPTY: Self = Self {
        control: Control::Break,
        immediate: 0,
        lhs: 0,
        operand: 0,
        rd: 0,
        rhs: 0,
    };
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Control {
    Alu(Alu),
    Auipc,
    Branch(Branch),
    Break,
    Jal,
    Jalr,
    Load(Load),
    Lui,
    Store(Width),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Alu {
    Add,
    And,
    Or,
    ShiftLeft,
    ShiftRightSigned,
    ShiftRightUnsigned,
    SetLessSigned,
    SetLessUnsigned,
    Subtract,
    Xor,
}

macro_rules! rv32_shift_alu {
    ($funct7:expr, $funct3:expr, $otherwise:expr) => {
        match ($funct7, $funct3) {
            (0x00, 0x1) => Alu::ShiftLeft,
            (0x00, 0x5) => Alu::ShiftRightUnsigned,
            (0x20, 0x5) => Alu::ShiftRightSigned,
            _ => $otherwise,
        }
    };
}

impl Alu {
    #[inline]
    fn evaluate(self, lhs: u32, rhs: u32) -> u32 {
        match self {
            Self::Add => lhs.wrapping_add(rhs),
            Self::And => lhs & rhs,
            Self::Or => lhs | rhs,
            Self::ShiftLeft => lhs.wrapping_shl(rhs & 31),
            Self::ShiftRightSigned => ((lhs as i32) >> (rhs & 31)) as u32,
            Self::ShiftRightUnsigned => lhs >> (rhs & 31),
            Self::SetLessSigned => u32::from((lhs as i32) < (rhs as i32)),
            Self::SetLessUnsigned => u32::from(lhs < rhs),
            Self::Subtract => lhs.wrapping_sub(rhs),
            Self::Xor => lhs ^ rhs,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Branch {
    Equal,
    GreaterOrEqualSigned,
    GreaterOrEqualUnsigned,
    LessSigned,
    LessUnsigned,
    NotEqual,
}

impl Branch {
    #[inline]
    fn taken(self, lhs: u32, rhs: u32) -> bool {
        match self {
            Self::Equal => lhs == rhs,
            Self::GreaterOrEqualSigned => (lhs as i32) >= (rhs as i32),
            Self::GreaterOrEqualUnsigned => lhs >= rhs,
            Self::LessSigned => (lhs as i32) < (rhs as i32),
            Self::LessUnsigned => lhs < rhs,
            Self::NotEqual => lhs != rhs,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct Load {
    signed: bool,
    width: Width,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Width {
    Byte,
    Half,
    Word,
}

impl Width {
    const fn bytes(self) -> usize {
        match self {
            Self::Byte => 1,
            Self::Half => 2,
            Self::Word => 4,
        }
    }
}

fn decode(instruction: u32, state: &Rv32State) -> Result<Decoded> {
    let opcode = instruction & 0x7f;
    let rd = field(instruction, 7);
    let rs1 = field(instruction, 15);
    let rs2 = field(instruction, 20);
    let lhs = state.read(rs1);
    let rhs = state.read(rs2);
    let funct3 = (instruction >> 12) & 7;
    let mut decoded = Decoded {
        control: Control::Break,
        immediate: 0,
        lhs,
        operand: rhs,
        rd,
        rhs,
    };

    decoded.control = match opcode {
        0x03 => {
            let load = match funct3 {
                0x0 => Load {
                    signed: true,
                    width: Width::Byte,
                },
                0x1 => Load {
                    signed: true,
                    width: Width::Half,
                },
                0x2 => Load {
                    signed: false,
                    width: Width::Word,
                },
                0x4 => Load {
                    signed: false,
                    width: Width::Byte,
                },
                0x5 => Load {
                    signed: false,
                    width: Width::Half,
                },
                _ => return Err(unsupported()),
            };
            decoded.immediate = signed(instruction >> 20, 12);
            Control::Load(load)
        }
        0x13 => {
            decoded.immediate = signed(instruction >> 20, 12);
            decoded.operand = decoded.immediate;
            let funct7 = instruction >> 25;
            Control::Alu(rv32_shift_alu!(
                funct7,
                funct3,
                match funct3 {
                    0x0 => Alu::Add,
                    0x2 => Alu::SetLessSigned,
                    0x3 => Alu::SetLessUnsigned,
                    0x4 => Alu::Xor,
                    0x6 => Alu::Or,
                    0x7 => Alu::And,
                    _ => return Err(unsupported()),
                }
            ))
        }
        0x17 => {
            decoded.immediate = instruction & 0xffff_f000;
            Control::Auipc
        }
        0x23 => {
            decoded.immediate = signed(
                ((instruction >> 25) & 0x7f) << 5 | (instruction >> 7) & 0x1f,
                12,
            );
            Control::Store(match funct3 {
                0x0 => Width::Byte,
                0x1 => Width::Half,
                0x2 => Width::Word,
                _ => return Err(unsupported()),
            })
        }
        0x33 => {
            let funct7 = instruction >> 25;
            Control::Alu(rv32_shift_alu!(
                funct7,
                funct3,
                match (funct7, funct3) {
                    (0x00, 0x0) => Alu::Add,
                    (0x20, 0x0) => Alu::Subtract,
                    (0x00, 0x2) => Alu::SetLessSigned,
                    (0x00, 0x3) => Alu::SetLessUnsigned,
                    (0x00, 0x4) => Alu::Xor,
                    (0x00, 0x6) => Alu::Or,
                    (0x00, 0x7) => Alu::And,
                    _ => return Err(unsupported()),
                }
            ))
        }
        0x37 => {
            decoded.immediate = instruction & 0xffff_f000;
            Control::Lui
        }
        0x63 => {
            decoded.immediate = signed(
                ((instruction >> 31) & 1) << 12
                    | ((instruction >> 7) & 1) << 11
                    | ((instruction >> 25) & 0x3f) << 5
                    | ((instruction >> 8) & 0xf) << 1,
                13,
            );
            Control::Branch(match funct3 {
                0x0 => Branch::Equal,
                0x1 => Branch::NotEqual,
                0x4 => Branch::LessSigned,
                0x5 => Branch::GreaterOrEqualSigned,
                0x6 => Branch::LessUnsigned,
                0x7 => Branch::GreaterOrEqualUnsigned,
                _ => return Err(unsupported()),
            })
        }
        0x67 if funct3 == 0 => {
            decoded.immediate = signed(instruction >> 20, 12);
            Control::Jalr
        }
        0x6f => {
            decoded.immediate = signed(
                ((instruction >> 31) & 1) << 20
                    | ((instruction >> 12) & 0xff) << 12
                    | ((instruction >> 20) & 1) << 11
                    | ((instruction >> 21) & 0x3ff) << 1,
                21,
            );
            Control::Jal
        }
        0x73 if instruction == 0x0010_0073 => Control::Break,
        _ => return Err(unsupported()),
    };
    Ok(decoded)
}

#[inline]
const fn field(instruction: u32, shift: u32) -> u8 {
    ((instruction >> shift) & 31) as u8
}

#[inline]
const fn signed(value: u32, bits: u32) -> u32 {
    ((value << (32 - bits)) as i32 >> (32 - bits)) as u32
}

#[inline]
const fn unsupported() -> Error {
    Error::new(ErrorKind::UnsupportedOpcode)
}
