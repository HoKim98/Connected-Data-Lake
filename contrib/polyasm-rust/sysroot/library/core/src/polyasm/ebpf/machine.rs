// The compiler and the portable entry point use this same instruction machine.

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fault {
    Unsupported,
    Budget,
    Encoding,
    ControlFlow,
    CallDepth,
    NonTermination,
    UnwrittenRegister,
    UnwrittenMemory,
    MemoryBounds,
    ReadOnly,
    FillWidth,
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
    CallStack(u64),
    Memory,
    // These values carry the low word of an allocation-relative address.
    // Equality within the same allocation is exact; their concrete integer
    // bits and memory authority remain open.
    StackBits,
    CallStackBits(u64),
    MemoryBits,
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

    fn low_word(self) -> Self {
        Self {
            bits: self.bits as u32 as u64,
            kind: match self.kind {
                Kind::Stack => Kind::StackBits,
                Kind::CallStack(frame) => Kind::CallStackBits(frame),
                Kind::Memory => Kind::MemoryBits,
                other => other,
            },
        }
    }
}

#[derive(Clone, Copy)]
struct Spill {
    address: usize,
    width: usize,
    value: Register,
}

#[derive(Clone, Copy)]
struct CallFrame {
    continuation: usize,
    saved: [Register; 5],
}

const UNWRITTEN: Register = Register { bits: 0, kind: Kind::Unwritten };

struct Machine<'a> {
    program: &'a [u64],
    memory: &'a [u8],
    input: bool,
    registers: [Register; 11],
    bytes: [u8; 512],
    initialized: [bool; 512],
    spills: [Option<Spill>; 128],
    calls: [CallFrame; 8],
    depth: usize,
    frame_serial: u64,
    linux: bool,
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
            if self.depth != 0
                && (value.kind != self.registers[10].kind || value.bits != self.registers[10].bits)
            {
                // uBPF restores R10 by adding the caller's stack usage.
                // A changed callee frame address requires that physical
                // stack layout rather than restoring a saved abstract base.
                return Err(Fault::Unsupported);
            }
        }
        *self.registers.get_mut(index).ok_or(Fault::Encoding)? = value;
        Ok(())
    }

    fn address(
        &mut self,
        register: usize,
        offset: i16,
        width: usize,
    ) -> Result<(Kind, usize), Fault> {
        let base = self.read(register)?;
        // This byte store belongs to the entry frame. Callee stacks have
        // distinct identities; their accesses and effects stay open until
        // the machine carries the corresponding per-frame byte stores.
        if matches!(base.kind, Kind::CallStack(_) | Kind::CallStackBits(_))
            || (base.kind == Kind::Stack && self.depth != 0)
        {
            return Err(Fault::Unsupported);
        }
        if !matches!(base.kind, Kind::Stack | Kind::Memory) {
            return Err(Fault::ScalarAddress);
        }
        let address = base.bits as i64 as i128 + offset as i128;
        let length = if base.kind == Kind::Stack { 512 } else { self.memory.len() };
        if address < 0 || address + width as i128 > length as i128 {
            return Err(Fault::MemoryBounds);
        }
        let address = address as usize;
        if base.kind == Kind::Stack && address % width != 0 {
            self.kernel(Fault::Alignment);
        }
        Ok((base.kind, address))
    }

    fn stack_load(&mut self, address: usize, width: usize) -> Result<Register, Fault> {
        let mut bits = 0;
        let mut held = None;
        for index in 0..width {
            if !self.initialized[address + index] {
                return Err(Fault::UnwrittenMemory);
            }
            if let Some(spill) = self.spills[(address + index) / 4] {
                if spill.address != address || spill.width != width {
                    if matches!(spill.value.kind, Kind::Stack | Kind::Memory) {
                        self.kernel(Fault::FillWidth);
                    }
                    return Err(Fault::Unsupported);
                }
                held = Some(spill.value);
            }
            bits |= u64::from(self.bytes[address + index]) << (8 * index);
        }
        Ok(held.unwrap_or(Register::scalar(bits)))
    }

    fn stack_store(&mut self, address: usize, width: usize, value: Register) -> Result<(), Fault> {
        if matches!(value.kind, Kind::CallStack(_) | Kind::CallStackBits(_)) {
            return Err(Fault::Unsupported);
        }
        if matches!(value.kind, Kind::Stack | Kind::Memory)
            && (width != 8 || address % 8 != 0)
        {
            return Err(Fault::Unsupported);
        }
        if matches!(value.kind, Kind::StackBits | Kind::MemoryBits)
            && (!matches!(width, 4 | 8) || address % 4 != 0)
        {
            return Err(Fault::Unsupported);
        }
        for index in address / 4..=(address + width - 1) / 4 {
            if let Some(spill) = self.spills[index]
                && (spill.address < address || spill.address + spill.width > address + width)
            {
                return Err(Fault::Unsupported);
            }
        }
        for index in 0..width {
            self.bytes[address + index] = (value.bits >> (8 * index)) as u8;
            self.initialized[address + index] = true;
        }
        let spill = (value.kind != Kind::Scalar).then_some(Spill { address, width, value });
        for index in address / 4..=(address + width - 1) / 4 {
            self.spills[index] = spill;
        }
        Ok(())
    }

    fn equal(&self, left: Register, right: Register) -> Result<bool, Fault> {
        if left.kind == right.kind {
            return Ok(left.bits == right.bits);
        }
        let nonnull = |value: Register| match value.kind {
            Kind::Stack => value.bits <= 512,
            Kind::Memory => value.bits <= self.memory.len() as u64,
            _ => false,
        };
        if (left.kind == Kind::Scalar && left.bits == 0 && nonnull(right))
            || (right.kind == Kind::Scalar && right.bits == 0 && nonnull(left))
        {
            return Ok(false);
        }
        Err(Fault::Unsupported)
    }

    fn compare_exchange(&mut self, dst: usize, src: usize, offset: i16, width: usize) -> Result<(), Fault> {
        let replacement = self.read(src)?;
        let expected = self.read(0)?;
        let (area, address) = self.address(dst, offset, width)?;
        if area == Kind::Memory { return Err(Fault::ReadOnly); }
        let previous = self.stack_load(address, width)?;
        let (expected, replacement) = if width == 4 {
            (expected.low_word(), replacement.low_word())
        } else { (expected, replacement) };
        if self.equal(previous, expected)? {
            self.stack_store(address, width, replacement)?;
        }
        self.write(0, previous)
    }

    fn atomic(&mut self, dst: usize, src: usize, offset: i16, width: usize, operation: i32) -> Result<(), Fault> {
        if operation == 0xf1 {
            return self.compare_exchange(dst, src, offset, width);
        }
        let operand = self.read(src)?;
        let (area, address) = self.address(dst, offset, width)?;
        if operation & 1 != 0 && src == 10 { self.kernel(Fault::FrameWrite); }
        if area == Kind::Memory { return Err(Fault::ReadOnly); }
        let previous = self.stack_load(address, width)?;
        let operand = if width == 4 { operand.low_word() } else { operand };
        let updated = if operation == 0xe1 {
            operand
        } else if previous.kind == Kind::Scalar && operand.kind == Kind::Scalar {
            let bits = match operation & !1 {
                0x00 => previous.bits.wrapping_add(operand.bits),
                0x40 => previous.bits | operand.bits,
                0x50 => previous.bits & operand.bits,
                0xa0 => previous.bits ^ operand.bits,
                _ => return Err(Fault::Unsupported),
            };
            Register::scalar(if width == 4 { bits as u32 as u64 } else { bits })
        } else {
            return Err(Fault::Unsupported);
        };
        self.stack_store(address, width, updated)?;
        if operation & 1 != 0 { self.write(src, previous)?; }
        Ok(())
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
        if offset != 0 && operation != 0xb0
            && !(matches!(operation, 0x30 | 0x90) && offset == 1)
        {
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
            if offset != 0 {
                if right.kind != Kind::Scalar { return Err(Fault::Unsupported); }
                let bits = match offset {
                    8 => right.bits as i8 as i64 as u64,
                    16 => right.bits as i16 as i64 as u64,
                    32 if wide => right.bits as i32 as i64 as u64,
                    _ => return Err(Fault::Unsupported),
                };
                return self.write(dst, Register::scalar(if wide { bits } else { bits as u32 as u64 }));
            }
            return self.write(
                dst,
                if wide {
                    right
                } else {
                    right.low_word()
                },
            );
        }
        let left = self.read(dst)?;
        if left.kind != Kind::Scalar || right.kind != Kind::Scalar {
            if wide
                && matches!(left.kind, Kind::Stack | Kind::Memory)
                && right.kind == Kind::Scalar
                && matches!(operation, 0x00 | 0x10)
            {
                if operation == 0x10 && left.kind == Kind::Stack {
                    self.kernel(Fault::StackSubtraction);
                }
                let bits = if operation == 0x00 {
                    left.bits.wrapping_add(right.bits)
                } else {
                    left.bits.wrapping_sub(right.bits)
                };
                if left.kind == Kind::Stack {
                    // Register arithmetic keeps a frame-relative signed
                    // displacement. The memory instruction adds its own
                    // offset before checking the final byte range.
                    let fixed = left.bits as i64 as i128 - 512;
                    let step = right.bits as i64 as i128;
                    let moved = if operation == 0x00 { fixed + step } else { fixed - step };
                    let limit = 1_i128 << 29;
                    if [fixed, step, moved].iter().any(|value| *value <= -limit || *value >= limit) {
                        self.kernel(Fault::Unsupported);
                    }
                }
                return self.write(
                    dst,
                    Register {
                        bits,
                        kind: left.kind,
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
        let bits = scalar_alu(opcode, offset == 1, left.bits, right.bits)?;
        self.write(dst, Register::scalar(bits))
    }

    fn execute(&mut self) -> Result<u64, Fault> {
        encoding_for(self.program, self.input)?;
        subprograms(self.program, self.linux)?;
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
                    let high =
                        *self.program.get(next).ok_or(Fault::Encoding)?;
                    if high as u32 != 0 {
                        return Err(Fault::Encoding);
                    }
                    // uBPF combines the two immediates. Linux additionally
                    // reserves the first slot's offset field.
                    if offset != 0 {
                        self.kernel(Fault::Encoding);
                    }
                    if src != 0 && !(self.input && src == 2 && imm == 0) {
                        return Err(Fault::Unsupported);
                    }
                    self.write(
                        dst,
                        if src == 2 {
                            Register { bits: high >> 32, kind: Kind::Memory }
                        } else {
                            Register::scalar(imm as u32 as u64 | high & 0xffff_ffff_0000_0000)
                        },
                    )?;
                    next += 1;
                }
                3 if opcode & 0xe0 == 0xc0 => {
                    let width = if opcode & 0x18 == 0 { 4 } else { 8 };
                    self.atomic(dst, src, offset, width, imm)?;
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
                        let (area, address) = self.address(src, offset, width)?;
                        if area == Kind::Memory {
                            let mut bits = 0;
                            for index in 0..width {
                                bits |= u64::from(self.memory[address + index]) << (8 * index);
                            }
                            self.write(dst, Register::scalar(bits))?;
                            pc = next;
                            continue;
                        }
                        let value = self.stack_load(address, width)?;
                        self.write(dst, value)?;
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
                        let (area, address) = self.address(dst, offset, width)?;
                        if area == Kind::Memory { return Err(Fault::ReadOnly); }
                        self.stack_store(address, width, value)?;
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
                        // A local return transfers the register state. The
                        // caller's later instruction consumes that value.
                        let result = self.registers[0];
                        if self.depth != 0 {
                            if self.linux && matches!(result.kind, Kind::Stack | Kind::CallStack(_)) {
                                return Err(Fault::PointerReturn);
                            }
                            self.depth -= 1;
                            let frame = self.calls[self.depth];
                            self.registers[6..=10].copy_from_slice(&frame.saved);
                            if self.linux {
                                self.registers[1..=5].fill(UNWRITTEN);
                            }
                            pc = frame.continuation;
                            continue;
                        }
                        let result = self.read(0)?;
                        if matches!(result.kind, Kind::CallStack(_) | Kind::CallStackBits(_)) {
                            self.kernel(Fault::PointerReturn);
                            return Err(Fault::Unsupported);
                        }
                        if matches!(result.kind, Kind::Stack | Kind::Memory) {
                            self.kernel(Fault::PointerReturn);
                            return Err(Fault::Unsupported);
                        }
                        if result.kind != Kind::Scalar { return Err(Fault::Unsupported); }
                        return Ok(result.bits);
                    }
                    if op == 0x80 {
                        if opcode != 0x85 || src != 1 { return Err(Fault::Unsupported); }
                        // Linux counts the entry frame in MAX_CALL_FRAMES;
                        // uBPF counts eight nested local calls separately.
                        if self.depth >= if self.linux { 7 } else { 8 } {
                            return Err(Fault::CallDepth);
                        }
                        if !matches!(self.registers[10].kind, Kind::Stack | Kind::CallStack(_))
                            || self.registers[10].bits != 512
                        {
                            return Err(Fault::Unsupported);
                        }
                        let mut saved = [UNWRITTEN; 5];
                        saved.copy_from_slice(&self.registers[6..=10]);
                        self.calls[self.depth] = CallFrame { continuation: next, saved };
                        self.depth += 1;
                        self.frame_serial += 1;
                        self.registers[10] = Register {
                            bits: 512, kind: Kind::CallStack(self.frame_serial),
                        };
                        if self.linux {
                            self.registers[0] = UNWRITTEN;
                            self.registers[6..=9].fill(UNWRITTEN);
                        }
                        pc = (next as i64 + imm as i64) as usize;
                        continue;
                    }
                    let take = if op == 0 {
                        if !matches!(opcode, 0x05 | 0x06) {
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
                    let target = next as i64 + jump_displacement(word);
                    if target < 0 || target >= self.program.len() as i64 {
                        return Err(Fault::ControlFlow);
                    }
                    if take {
                        next = target as usize;
                        // A jump changes no register or memory. Re-entering
                        // this same taken branch repeats the complete state.
                        if next == pc {
                            return Err(Fault::NonTermination);
                        }
                    }
                }
                _ => return Err(Fault::Unsupported),
            }
            pc = next;
        }
    }
}

/// Checks the scalar ALU encoding whose physical registers are Rust operands.
pub(super) fn alu_encoding(opcode: u8, immediate: i32) -> Result<(), Fault> {
    if !matches!(opcode & 7, 4 | 7) || opcode & 0xf0 > 0xc0 {
        return Err(Fault::Unsupported);
    }
    if (opcode & 8 != 0 && immediate != 0)
        || (opcode & 0xf0 == 0x80 && (opcode & 8 != 0 || immediate != 0))
    {
        return Err(Fault::Encoding);
    }
    Ok(())
}

/// The portable scalar entry point and instruction streams share each
/// operation.
#[inline]
pub(super) fn alu(
    opcode: u8,
    immediate: i32,
    left: u64,
    source: u64,
) -> Result<u64, Fault> {
    alu_encoding(opcode, immediate)?;
    let right = if opcode & 8 != 0 {
        source
    } else if opcode & 7 == 7 {
        immediate as i64 as u64
    } else {
        immediate as u32 as u64
    };
    scalar_alu(opcode, false, left, right)
}

#[inline]
pub(super) fn scalar_alu(
    opcode: u8,
    signed: bool,
    left: u64,
    right: u64,
) -> Result<u64, Fault> {
    let wide = opcode & 7 == 7;
    let width = if wide { 64 } else { 32 };
    let a = if wide { left } else { left as u32 as u64 };
    let b = if wide { right } else { right as u32 as u64 };
    let shift = b as u32 & (width - 1);
    let bits = match opcode & 0xf0 {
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
        0xb0 => b,
        0xc0 if wide => ((a as i64) >> shift) as u64,
        0xc0 => ((a as i32) >> shift) as u32 as u64,
        _ => return Err(Fault::Unsupported),
    };
    Ok(if wide { bits } else { bits as u32 as u64 })
}

pub(super) fn jump_displacement(word: u64) -> i64 {
    if word as u8 == 0x06 {
        (word >> 32) as i32 as i64
    } else {
        (word >> 16) as i16 as i64
    }
}

pub(super) fn local_call(word: u64) -> bool {
    word as u8 == 0x85 && word >> 12 & 15 == 1
}

pub(super) fn has_local_call(program: &[u64]) -> bool {
    let mut pc = 0;
    while pc < program.len() {
        if local_call(program[pc]) { return true; }
        pc += if program[pc] as u8 == 0x18 { 2 } else { 1 };
    }
    false
}

/// Local call targets delimit subprograms even when the call is unreachable.
/// Branches stay in that interval; the two consumers retain their own
/// terminal-instruction rules.
pub(super) fn subprograms(program: &[u64], linux: bool) -> Result<(), Fault> {
    if !linux && !has_local_call(program) { return Ok(()); }
    if program.is_empty() { return Err(Fault::Encoding); }
    if program.len() >= 65536 { return Err(Fault::Budget); }
    let mut entries = [0u64; 1024];
    entries[0] = 1;
    let mut pc = 0;
    while pc < program.len() {
        if local_call(program[pc]) {
            let target = pc as i64 + 1 + (program[pc] >> 32) as i32 as i64;
            if target < 0 || target >= program.len() as i64 { return Err(Fault::ControlFlow); }
            let target = target as usize;
            entries[target / 64] |= 1 << (target % 64);
        }
        pc += if program[pc] as u8 == 0x18 { 2 } else { 1 };
    }
    let mut start = 0;
    while start < program.len() {
        let mut end = start + 1;
        while end < program.len() && entries[end / 64] & (1 << (end % 64)) == 0 {
            end += 1;
        }
        let terminal = program[end - 1] as u8;
        let ending = matches!(terminal, 0x95 | 0x05 | 0x06)
            || (!linux && end >= start + 2 && matches!(program[end - 2] as u8, 0x05 | 0x06));
        if !ending { return Err(Fault::ControlFlow); }
        pc = start;
        while pc < end {
            let word = program[pc];
            let opcode = word as u8;
            if matches!(opcode & 7, 5 | 6) && !matches!(opcode, 0x85 | 0x95) {
                let target = pc as i64 + 1 + jump_displacement(word);
                if target < start as i64 || target >= end as i64 {
                    return Err(Fault::ControlFlow);
                }
            }
            pc += if opcode == 0x18 { 2 } else { 1 };
        }
        start = end;
    }
    Ok(())
}

pub(super) fn encoding(program: &[u64]) -> Result<(), Fault> {
    encoding_for(program, false)
}

pub(super) fn encoding_for(program: &[u64], input: bool) -> Result<(), Fault> {
    if program.is_empty() {
        return Err(Fault::Encoding);
    }
    if program.len() >= 65536 {
        return Err(Fault::Budget);
    }
    let mut boundaries = [0u64; 1024];
    let mut cursor = 0;
    while cursor < program.len() {
        boundaries[cursor / 64] |= 1 << (cursor % 64);
        cursor += if program[cursor] as u8 == 0x18 { 2 } else { 1 };
    }
    let is_instruction = |target: i64| target >= 0 && target < program.len() as i64
        && boundaries[target as usize / 64] & (1 << (target as usize % 64)) != 0;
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
        // Linux stack arguments use R11 as a DW base with a directed,
        // aligned offset. Their frame/prototype transfer stays open here;
        // the remaining register and reserved fields still apply.
        let stack_load = opcode == 0x79 && src == 11 && offset > 0 && offset % 8 == 0;
        let stack_store = matches!(opcode, 0x7a | 0x7b) && dst == 11 && offset < 0 && offset % 8 == 0;
        if (dst > 10 && !stack_store) || (src > 10 && !stack_load) {
            return Err(Fault::Encoding);
        }
        if stack_load || stack_store {
            if (opcode == 0x7a && src != 0) || (opcode != 0x7a && imm != 0) {
                return Err(Fault::Encoding);
            }
            return Err(Fault::Unsupported);
        }
        let mut next = pc + 1;
        match class {
            4 | 7 => {
                if op == 0xd0 {
                    // ALU64 defines unconditional BSWAP with TO_LE alone.
                    // TO_BE in that class is a reserved opcode.
                    if class == 7 && reg { return Err(Fault::Encoding); }
                    if class != 4
                        || offset != 0
                        || src != 0
                        || !matches!(imm, 16 | 32 | 64)
                    {
                        return Err(Fault::Unsupported);
                    }
                } else if op == 0xb0 {
                    if reg {
                        // Address-space conversion has its own arena input.
                        if class == 7 && offset == 1 {
                            return Err(if matches!(imm, 1 | 65536) { Fault::Unsupported } else { Fault::Encoding });
                        }
                        if imm != 0 || !(matches!(offset, 0 | 8 | 16) || class == 7 && offset == 32) {
                            return Err(Fault::Encoding);
                        }
                    } else if src != 0 || offset != 0 {
                        return Err(Fault::Encoding);
                    }
                } else {
                    if op > 0xc0 {
                        // The arithmetic opcode table ends at END (0xd).
                        // Codes 0xe and 0xf are reserved encodings.
                        return Err(Fault::Encoding);
                    }
                    if (op == 0 && offset != 0)
                        || (matches!(op, 0x30 | 0x90) && !matches!(offset, 0 | 1))
                    {
                        return Err(Fault::Encoding);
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
                // Continuation fields are structural, before any special
                // source resolves an external allocation or symbol.
                if *program.get(next).ok_or(Fault::Encoding)? as u32 != 0 {
                    return Err(Fault::Encoding);
                }
                if src != 0 && !(input && src == 2 && imm == 0) {
                    return Err(Fault::Unsupported);
                }
                next += 1;
            }
            3 if opcode & 0xe0 == 0xc0 => match imm {
                0x00 | 0x01 | 0x40 | 0x41 | 0x50 | 0x51 | 0xa0 | 0xa1 | 0xe1 | 0xf1 => {
                    if !matches!(opcode & 0x18, 0 | 0x18) { return Err(Fault::Encoding); }
                }
                // Acquire and release use their own size rules. Their valid
                // encodings remain separate from the implemented RMW set.
                0x100 | 0x110 => return Err(Fault::Unsupported),
                _ => return Err(Fault::Encoding),
            },
            // Sign-extending loads define B/H/W widths; DW has no
            // wider destination and occupies a reserved encoding.
            1 if opcode & 0xe0 == 0x80 && opcode & 0x18 == 0x18 => {
                return Err(Fault::Encoding);
            }
            1 | 2 | 3 if opcode & 0xe0 == 0x60 => {
                if (class == 2 && src != 0) || (class != 2 && imm != 0) {
                    return Err(Fault::Encoding);
                }
            }
            5 | 6 if op == 0x80 => {
                // The local and helper forms reserve dst/off. Kfunc retains
                // its separate offset ABI and open symbol resolution.
                if opcode != 0x85 || dst != 0 || src > 2 || (src != 2 && offset != 0) {
                    return Err(Fault::Encoding);
                }
                if src != 1 { return Err(Fault::Unsupported); }
                if !is_instruction(next as i64 + imm as i64) {
                    return Err(Fault::ControlFlow);
                }
            }
            5 | 6 => {
                if opcode == 0x95 {
                    if dst != 0 || src != 0 || imm != 0 || offset != 0 {
                        return Err(Fault::Encoding);
                    }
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
                        if !matches!(opcode, 0x05 | 0x06) {
                            return Err(Fault::Unsupported);
                        }
                        if dst != 0 || src != 0
                            || (opcode == 0x05 && imm != 0)
                            || (opcode == 0x06 && offset != 0)
                        {
                            return Err(Fault::Encoding);
                        }
                    } else if (!reg && src != 0) || (reg && imm != 0) {
                        return Err(Fault::Encoding);
                    }
                    let target = next as i64 + jump_displacement(word);
                    if !is_instruction(target) {
                        return Err(Fault::ControlFlow);
                    }
                }
            }
            // IMM is defined only for LD | DW, handled above. Other
            // load/store classes and widths with this mode are malformed.
            0..=3 if opcode & 0xe0 == 0 => return Err(Fault::Encoding),
            _ => return Err(Fault::Unsupported),
        }
        // Field and target boundaries cover every encoded slot. The
        // consumer's subprogram rule and executed PC handle fallthrough.
        pc = next;
    }
    Ok(())
}

pub(super) fn run(program: &[u64]) -> Outcome {
    run_start(program, None, &[])
}

pub(super) fn run_input(program: &[u64], scalar: u64, memory: &[u8]) -> Outcome {
    run_start(program, Some(scalar), memory)
}

fn run_profile(program: &[u64], scalar: Option<u64>, memory: &[u8], linux: bool) -> Outcome {
    let mut machine = Machine {
        program,
        memory,
        input: scalar.is_some(),
        registers: [Register {
            bits: 0,
            kind: Kind::Unwritten,
        }; 11],
        bytes: [0; 512],
        initialized: [false; 512],
        spills: [None; 128],
        calls: [CallFrame { continuation: 0, saved: [UNWRITTEN; 5] }; 8],
        depth: 0,
        frame_serial: 0,
        linux,
        kernel: None,
        steps: 0,
    };
    machine.registers[10] = Register {
        bits: 512,
        kind: Kind::Stack,
    };
    if let Some(scalar) = scalar {
        machine.registers[0] = Register::scalar(scalar);
    }
    let result = machine.execute();
    Outcome {
        result,
        kernel: machine.kernel,
        steps: machine.steps,
    }
}

fn run_start(program: &[u64], scalar: Option<u64>, memory: &[u8]) -> Outcome {
    let mut outcome = run_profile(program, scalar, memory, false);
    if has_local_call(program) {
        let kernel = run_profile(program, scalar, memory, true);
        outcome.kernel = match (kernel.kernel, kernel.result.err()) {
            (Some(Fault::Unsupported | Fault::Budget) | None, Some(fault)) => Some(fault),
            (fault, _) => fault,
        };
    } else if let Err(fault) = subprograms(program, true) {
        outcome.kernel = Some(fault);
    }
    outcome
}
