// The compiler and the portable entry point use this same instruction machine.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Unsupported,
    Budget,
    Encoding,
    ControlFlow,
    UnwrittenRegister,
    UnwrittenMemory,
    MemoryBounds,
    ScalarAddress,
    PointerReturn,
    FrameWrite,
    StackSubtraction,
    ImmediateZero,
    Alignment,
    Shift,
}

pub(super) struct Outcome {
    pub(super) result: Result<u64, Fault>,
    pub(super) kernel: Option<Fault>,
    pub(super) steps: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Unwritten,
    Scalar,
    Stack,
}

#[derive(Clone, Copy)]
struct Register {
    bits: u64,
    kind: Kind,
}

impl Register {
    fn scalar(bits: u64) -> Self {
        Self {
            bits,
            kind: Kind::Scalar,
        }
    }
}

struct Machine<'a> {
    program: &'a [u64],
    registers: [Register; 11],
    bytes: [u8; 512],
    initialized: [bool; 512],
    spills: [Kind; 64],
    kernel: Option<Fault>,
    steps: u64,
}

impl Machine<'_> {
    fn kernel(&mut self, fault: Fault) {
        if self.kernel.is_none() || self.kernel == Some(Fault::Unsupported) {
            self.kernel = Some(fault);
        }
    }

    fn read(&self, index: usize) -> Result<Register, Fault> {
        let register = *self.registers.get(index).ok_or(Fault::Encoding)?;
        if register.kind == Kind::Unwritten {
            Err(Fault::UnwrittenRegister)
        } else {
            Ok(register)
        }
    }

    fn write(&mut self, index: usize, value: Register) -> Result<(), Fault> {
        if index == 10 {
            self.kernel(Fault::FrameWrite);
        }
        *self.registers.get_mut(index).ok_or(Fault::Encoding)? = value;
        Ok(())
    }

    fn address(
        &mut self,
        register: usize,
        offset: i16,
        width: usize,
    ) -> Result<usize, Fault> {
        let base = self.read(register)?;
        if base.kind != Kind::Stack {
            return Err(Fault::ScalarAddress);
        }
        let address = base.bits as i64 as i128 + offset as i128;
        if address < 0 || address + width as i128 > 512 {
            return Err(Fault::MemoryBounds);
        }
        let address = address as usize;
        if address % width != 0 {
            self.kernel(Fault::Alignment);
        }
        Ok(address)
    }

    fn alu(
        &mut self,
        opcode: u8,
        dst: usize,
        src: usize,
        offset: i16,
        imm: i32,
    ) -> Result<(), Fault> {
        let operation = opcode & 0xf0;
        let wide = opcode & 7 == 7;
        let register = opcode & 8 != 0;
        if operation == 0xd0 {
            if wide || offset != 0 || src != 0 || !matches!(imm, 16 | 32 | 64) {
                return Err(Fault::Unsupported);
            }
            let value = self.read(dst)?;
            if value.kind != Kind::Scalar {
                return Err(Fault::Unsupported);
            }
            let bits = match (imm, register) {
                (16, false) => value.bits as u16 as u64,
                (32, false) => value.bits as u32 as u64,
                (64, false) => value.bits,
                (16, true) => (value.bits as u16).swap_bytes() as u64,
                (32, true) => (value.bits as u32).swap_bytes() as u64,
                (64, true) => value.bits.swap_bytes(),
                _ => return Err(Fault::Unsupported),
            };
            return self.write(dst, Register::scalar(bits));
        }
        if offset != 0 && !(matches!(operation, 0x30 | 0x90) && offset == 1) {
            return Err(Fault::Unsupported);
        }
        if (!register && src != 0) || (register && imm != 0) {
            return Err(Fault::Encoding);
        }
        let right = if register {
            self.read(src)?
        } else {
            Register::scalar(if wide {
                imm as i64 as u64
            } else {
                imm as u32 as u64
            })
        };
        if operation == 0xb0 {
            if !wide && right.kind != Kind::Scalar {
                return Err(Fault::Unsupported);
            }
            return self.write(
                dst,
                if wide {
                    right
                } else {
                    Register::scalar(right.bits as u32 as u64)
                },
            );
        }
        let left = self.read(dst)?;
        if left.kind != Kind::Scalar || right.kind != Kind::Scalar {
            if wide
                && left.kind == Kind::Stack
                && right.kind == Kind::Scalar
                && matches!(operation, 0x00 | 0x10)
            {
                if operation == 0x10 {
                    self.kernel(Fault::StackSubtraction);
                }
                let bits = if operation == 0x00 {
                    left.bits.wrapping_add(right.bits)
                } else {
                    left.bits.wrapping_sub(right.bits)
                };
                if bits > 512 {
                    self.kernel(Fault::Unsupported);
                }
                return self.write(
                    dst,
                    Register {
                        bits,
                        kind: Kind::Stack,
                    },
                );
            }
            return Err(Fault::Unsupported);
        }
        if matches!(operation, 0x30 | 0x90) && !register && imm == 0 {
            self.kernel(Fault::ImmediateZero);
        }
        let width = if wide { 64 } else { 32 };
        if matches!(operation, 0x60 | 0x70 | 0xc0)
            && !register
            && (imm < 0 || imm >= width)
        {
            self.kernel(Fault::Shift);
        }
        if operation == 0x80 && (register || imm != 0) {
            return Err(Fault::Encoding);
        }
        let a = if wide {
            left.bits
        } else {
            left.bits as u32 as u64
        };
        let b = if wide {
            right.bits
        } else {
            right.bits as u32 as u64
        };
        let shift = b as u32 & (width as u32 - 1);
        let signed = offset == 1;
        let bits = match operation {
            0x00 => a.wrapping_add(b),
            0x10 => a.wrapping_sub(b),
            0x20 => a.wrapping_mul(b),
            0x30 if b == 0 => 0,
            0x30 if signed && wide => (a as i64).wrapping_div(b as i64) as u64,
            0x30 if signed => (a as i32).wrapping_div(b as i32) as u32 as u64,
            0x30 => a / b,
            0x40 => a | b,
            0x50 => a & b,
            0x60 => a << shift,
            0x70 => a >> shift,
            0x80 => a.wrapping_neg(),
            0x90 if b == 0 => a,
            0x90 if signed && wide => (a as i64).wrapping_rem(b as i64) as u64,
            0x90 if signed => (a as i32).wrapping_rem(b as i32) as u32 as u64,
            0x90 => a % b,
            0xa0 => a ^ b,
            0xc0 if wide => ((a as i64) >> shift) as u64,
            0xc0 => ((a as i32) >> shift) as u32 as u64,
            _ => return Err(Fault::Unsupported),
        };
        self.write(
            dst,
            Register::scalar(if wide { bits } else { bits as u32 as u64 }),
        )
    }

    fn execute(&mut self) -> Result<u64, Fault> {
        encoding(self.program)?;
        let mut pc = 0usize;
        loop {
            if self.steps == 65536 {
                return Err(Fault::Budget);
            }
            let word = *self.program.get(pc).ok_or(Fault::ControlFlow)?;
            self.steps += 1;
            let opcode = word as u8;
            let dst = (word >> 8 & 15) as usize;
            let src = (word >> 12 & 15) as usize;
            let offset = (word >> 16) as i16;
            let imm = (word >> 32) as i32;
            let class = opcode & 7;
            let mut next = pc + 1;
            match class {
                4 | 7 => self.alu(opcode, dst, src, offset, imm)?,
                0 if opcode == 0x18 => {
                    if src != 0 || offset != 0 {
                        return Err(Fault::Unsupported);
                    }
                    let high =
                        *self.program.get(next).ok_or(Fault::Encoding)?;
                    if high as u32 != 0 {
                        return Err(Fault::Encoding);
                    }
                    self.write(
                        dst,
                        Register::scalar(
                            imm as u32 as u64 | high & 0xffff_ffff_0000_0000,
                        ),
                    )?;
                    next += 1;
                }
                1 | 2 | 3 if opcode & 0xe0 == 0x60 => {
                    let width = match opcode & 0x18 {
                        0 => 4,
                        8 => 2,
                        16 => 1,
                        _ => 8,
                    };
                    if class == 1 {
                        if imm != 0 {
                            return Err(Fault::Encoding);
                        }
                        let address = self.address(src, offset, width)?;
                        let mut bits = 0;
                        for index in 0..width {
                            if !self.initialized[address + index] {
                                return Err(Fault::UnwrittenMemory);
                            }
                            if self.spills[(address + index) / 8] == Kind::Stack
                                && (width != 8 || address % 8 != 0)
                            {
                                return Err(Fault::Unsupported);
                            }
                            bits |= (self.bytes[address + index] as u64)
                                << (8 * index);
                        }
                        let kind = if width == 8 && address % 8 == 0 {
                            self.spills[address / 8]
                        } else {
                            Kind::Scalar
                        };
                        self.write(dst, Register { bits, kind })?;
                    } else {
                        if (class == 2 && src != 0) || (class == 3 && imm != 0)
                        {
                            return Err(Fault::Encoding);
                        }
                        let value = if class == 2 {
                            Register::scalar(imm as i64 as u64)
                        } else {
                            self.read(src)?
                        };
                        let address = self.address(dst, offset, width)?;
                        if value.kind == Kind::Stack
                            && (width != 8 || address % 8 != 0)
                        {
                            return Err(Fault::Unsupported);
                        }
                        for index in 0..width {
                            if self.spills[(address + index) / 8] == Kind::Stack
                                && (width != 8 || address % 8 != 0)
                            {
                                return Err(Fault::Unsupported);
                            }
                            self.bytes[address + index] =
                                (value.bits >> (8 * index)) as u8;
                            self.initialized[address + index] = true;
                            self.spills[(address + index) / 8] = Kind::Scalar;
                        }
                        if width == 8 && address % 8 == 0 {
                            self.spills[address / 8] = value.kind;
                        }
                    }
                }
                5 | 6 => {
                    let op = opcode & 0xf0;
                    let wide = class == 5;
                    let reg = opcode & 8 != 0;
                    if op == 0x90 && wide && !reg {
                        if dst != 0 || src != 0 || offset != 0 || imm != 0 {
                            return Err(Fault::Encoding);
                        }
                        let result = self.read(0)?;
                        if result.kind == Kind::Stack {
                            self.kernel(Fault::PointerReturn);
                            return Err(Fault::Unsupported);
                        }
                        return Ok(result.bits);
                    }
                    if op == 0x80 {
                        return Err(Fault::Unsupported);
                    }
                    let take = if op == 0 {
                        if !wide || reg || dst != 0 || src != 0 || imm != 0 {
                            return Err(Fault::Unsupported);
                        }
                        true
                    } else {
                        if (!reg && src != 0) || (reg && imm != 0) {
                            return Err(Fault::Encoding);
                        }
                        let left = self.read(dst)?;
                        let right = if reg {
                            self.read(src)?
                        } else {
                            Register::scalar(if wide {
                                imm as i64 as u64
                            } else {
                                imm as u32 as u64
                            })
                        };
                        if left.kind != Kind::Scalar
                            || right.kind != Kind::Scalar
                        {
                            return Err(Fault::Unsupported);
                        }
                        let a = if wide {
                            left.bits
                        } else {
                            left.bits as u32 as u64
                        };
                        let b = if wide {
                            right.bits
                        } else {
                            right.bits as u32 as u64
                        };
                        let sa = if wide { a as i64 } else { a as i32 as i64 };
                        let sb = if wide { b as i64 } else { b as i32 as i64 };
                        match op {
                            0x10 => a == b,
                            0x20 => a > b,
                            0x30 => a >= b,
                            0x40 => a & b != 0,
                            0x50 => a != b,
                            0x60 => sa > sb,
                            0x70 => sa >= sb,
                            0xa0 => a < b,
                            0xb0 => a <= b,
                            0xc0 => sa < sb,
                            0xd0 => sa <= sb,
                            _ => return Err(Fault::Unsupported),
                        }
                    };
                    let target = next as i64 + offset as i64;
                    if target < 0 || target >= self.program.len() as i64 {
                        return Err(Fault::ControlFlow);
                    }
                    if take {
                        next = target as usize;
                        if next > 0 && self.program[next - 1] as u8 == 0x18 {
                            return Err(Fault::ControlFlow);
                        }
                    }
                }
                _ => return Err(Fault::Unsupported),
            }
            pc = next;
        }
    }
}

pub(super) fn encoding(program: &[u64]) -> Result<(), Fault> {
    if program.is_empty() {
        return Err(Fault::Encoding);
    }
    if program.len() >= 65536 {
        return Err(Fault::Budget);
    }
    let mut pc = 0;
    while pc < program.len() {
        let word = program[pc];
        let opcode = word as u8;
        let class = opcode & 7;
        let op = opcode & 0xf0;
        let reg = opcode & 8 != 0;
        let dst = word >> 8 & 15;
        let src = word >> 12 & 15;
        let offset = (word >> 16) as i16;
        let imm = (word >> 32) as i32;
        if dst > 10 || src > 10 {
            return Err(Fault::Encoding);
        }
        let mut next = pc + 1;
        let mut falls = true;
        match class {
            4 | 7 => {
                if op == 0xd0 {
                    if class != 4
                        || offset != 0
                        || src != 0
                        || !matches!(imm, 16 | 32 | 64)
                    {
                        return Err(Fault::Unsupported);
                    }
                } else {
                    if op > 0xc0 {
                        return Err(Fault::Unsupported);
                    }
                    if offset != 0
                        && !(matches!(op, 0x30 | 0x90) && offset == 1)
                    {
                        return Err(Fault::Unsupported);
                    }
                    if (!reg && src != 0)
                        || (reg && imm != 0)
                        || (op == 0x80 && (reg || imm != 0))
                    {
                        return Err(Fault::Encoding);
                    }
                }
            }
            0 if opcode == 0x18 => {
                if src != 0 || offset != 0 {
                    return Err(Fault::Unsupported);
                }
                if *program.get(next).ok_or(Fault::Encoding)? as u32 != 0 {
                    return Err(Fault::Encoding);
                }
                next += 1;
            }
            1 | 2 | 3 if opcode & 0xe0 == 0x60 => {
                if (class == 2 && src != 0) || (class != 2 && imm != 0) {
                    return Err(Fault::Encoding);
                }
            }
            5 | 6 => {
                if opcode == 0x95 {
                    if dst != 0 || src != 0 || imm != 0 || offset != 0 {
                        return Err(Fault::Encoding);
                    }
                    falls = false;
                } else {
                    if !matches!(
                        op,
                        0 | 0x10
                            | 0x20
                            | 0x30
                            | 0x40
                            | 0x50
                            | 0x60
                            | 0x70
                            | 0xa0
                            | 0xb0
                            | 0xc0
                            | 0xd0
                    ) {
                        return Err(Fault::Unsupported);
                    }
                    if op == 0 {
                        if opcode != 5 || dst != 0 || src != 0 || imm != 0 {
                            return Err(Fault::Unsupported);
                        }
                        falls = false;
                    } else if (!reg && src != 0) || (reg && imm != 0) {
                        return Err(Fault::Encoding);
                    }
                    let target = next as i64 + offset as i64;
                    if target < 0
                        || target >= program.len() as i64
                        || (target > 0
                            && program[target as usize - 1] as u8 == 0x18)
                    {
                        return Err(Fault::ControlFlow);
                    }
                }
            }
            _ => return Err(Fault::Unsupported),
        }
        if falls && next >= program.len() {
            return Err(Fault::ControlFlow);
        }
        pc = next;
    }
    Ok(())
}

pub(super) fn run(program: &[u64]) -> Outcome {
    let mut machine = Machine {
        program,
        registers: [Register {
            bits: 0,
            kind: Kind::Unwritten,
        }; 11],
        bytes: [0; 512],
        initialized: [false; 512],
        spills: [Kind::Scalar; 64],
        kernel: None,
        steps: 0,
    };
    machine.registers[10] = Register {
        bits: 512,
        kind: Kind::Stack,
    };
    let result = machine.execute();
    Outcome {
        result,
        kernel: machine.kernel,
        steps: machine.steps,
    }
}
