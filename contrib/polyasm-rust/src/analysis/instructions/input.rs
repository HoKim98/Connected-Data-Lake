//! Encoded programs with an open scalar and one read-only allocation.

use super::machine::{self, Fault};
use super::super::register::{Alu, Jump, Register, Tnum};

pub(super) enum Failure {
    Machine(Fault),
    PointerOffset,
}

impl From<Fault> for Failure {
    fn from(fault: Fault) -> Self { Self::Machine(fault) }
}

#[derive(Clone, Copy)]
struct PointerOffset {
    fixed: i32,
    variable: Register,
}

impl PointerOffset {
    fn initial(offset: u64) -> Self {
        match i32::try_from(offset) {
            Ok(fixed) => Self { fixed, variable: Register::known(0) },
            Err(_) => Self { fixed: 0, variable: Register::known(offset) },
        }
    }

    fn sane(fixed: i32, variable: Tnum, minimum: i64) -> bool {
        const LIMIT: i64 = 1 << 29;
        let inside = |value: i64| -LIMIT < value && value < LIMIT;
        (!variable.is_const() || inside(variable.value as i64))
            && inside(i64::from(fixed)) && inside(minimum)
    }

    fn step(self, value: Register, subtract: bool) -> Result<Self, Failure> {
        if !Self::sane(0, value.var_off, value.smin())
            || !Self::sane(self.fixed, self.variable.var_off, self.variable.smin())
        {
            return Err(Failure::PointerOffset);
        }
        let fixed = i128::from(self.fixed) + if subtract {
            -i128::from(value.smin())
        } else { i128::from(value.smin()) };
        if value.var_off.is_const() && let Ok(fixed) = i32::try_from(fixed) {
            if !Self::sane(fixed, self.variable.var_off, self.variable.smin()) {
                return Err(Failure::PointerOffset);
            }
            return Ok(Self { fixed, ..self });
        }
        // Linux checks the new signed bounds before reg_bounds_sync. An
        // overflow opens both signed bounds, including S64_MIN.
        let minimum = if subtract { self.variable.smin().checked_sub(value.smax()) }
            else { self.variable.smin().checked_add(value.smin()) };
        let maximum = if subtract { self.variable.smax().checked_sub(value.smin()) }
            else { self.variable.smax().checked_add(value.smax()) };
        let minimum = if maximum.is_some() { minimum.unwrap_or(i64::MIN) } else { i64::MIN };
        let bits = if subtract { self.variable.var_off.sub(value.var_off) }
            else { self.variable.var_off.add(value.var_off) };
        if !Self::sane(self.fixed, bits, minimum) { return Err(Failure::PointerOffset); }
        Ok(Self { fixed: self.fixed,
            variable: self.variable.alu(if subtract { Alu::Sub } else { Alu::Add }, value, false) })
    }
}

#[derive(Clone, Copy)]
enum Value {
    Unwritten,
    Scalar(Register),
    Pointer { memory: bool, frame: u32, low: i128, high: i128, offset: PointerOffset },
}

#[derive(Clone, Copy)]
struct Spill { value: Value, width: usize, identity: Identity }

#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    id: u32,
    offset: i32,
    width: Option<u32>,
}

impl Identity {
    const NONE: Self = Self { id: 0, offset: 0, width: None };

    fn shifted(self, constant: i64, width: u32) -> Self {
        if self.id == 0 || self.width.is_some() { return Self::NONE; }
        let Ok(offset) = i32::try_from(constant) else { return Self::NONE; };
        Self { offset, width: Some(width), ..self }
    }

    fn linked(self, known: Self, value: Register) -> Option<(Self, Register)> {
        if self.id == 0 || self.id != known.id { return None; }
        if let (Some(a), Some(b)) = (self.width, known.width) && a != b { return None; }
        if self.offset == known.offset { return Some((known, value)); }
        // The difference of two s32 deltas uses s64 arithmetic before the
        // register addition; an ALU32 link then zero-extends its result.
        let delta = i64::from(self.offset) - i64::from(known.offset);
        let narrow = self.width == Some(32) || known.width == Some(32);
        Some((self, value.add_const(delta, narrow)))
    }
}

#[derive(Clone)]
struct Stack {
    id: u32,
    bytes: [Option<Register>; 512],
    spills: [Option<Spill>; 64],
}

impl Stack {
    fn new(id: u32) -> Self { Self { id, bytes: [None; 512], spills: [None; 64] } }
}

#[derive(Clone)]
struct CallFrame {
    continuation: usize,
    saved: [Value; 5],
    identities: [Identity; 5],
}

#[derive(Clone)]
struct State {
    registers: [Value; 11],
    identities: [Identity; 11],
    next_identity: u32,
    next_frame: u32,
    stacks: Vec<Stack>,
    calls: Vec<CallFrame>,
}

impl State {
    fn read(&self, register: usize) -> Result<Value, Fault> {
        match self.registers[register] {
            Value::Unwritten => Err(Fault::UnwrittenRegister),
            value => Ok(value),
        }
    }

    fn write(&mut self, register: usize, value: Value, linux: bool) -> Result<(), Fault> {
        if linux && register == 10 { return Err(Fault::FrameWrite); }
        self.registers[register] = value;
        self.identities[register] = Identity::NONE;
        Ok(())
    }

    fn copy_identity(&mut self, register: usize) -> Result<Identity, Fault> {
        let Value::Scalar(value) = self.read(register)? else { return Ok(Identity::NONE); };
        // A move or fitting spill starts a fresh group for a value that
        // already carries the kernel's single ADD/SUB constant relation.
        if self.identities[register].width.is_some() {
            self.identities[register] = Identity::NONE;
        }
        if value.var_off.is_const() { return Ok(Identity::NONE); }
        if self.identities[register].id == 0 {
            self.next_identity = self.next_identity.checked_add(1).ok_or(Fault::Budget)?;
            self.identities[register] = Identity { id: self.next_identity, ..Identity::NONE };
        }
        Ok(self.identities[register])
    }

    fn refine_register(&mut self, register: usize, value: Register) {
        self.registers[register] = Value::Scalar(value);
        let identity = self.identities[register];
        if identity.id == 0 { return; }
        for index in 0..11 {
            if let Some((linked, refined)) = self.identities[index].linked(identity, value) {
                self.registers[index] = Value::Scalar(refined);
                self.identities[index] = linked;
            }
        }
        for frame in &mut self.calls {
            for (register, id) in frame.saved.iter_mut().zip(&mut frame.identities) {
                if let Some((linked, refined)) = id.linked(identity, value) {
                    *register = Value::Scalar(refined);
                    *id = linked;
                }
            }
        }
        for stack in &mut self.stacks {
            for (slot, spill) in stack.spills.iter_mut().enumerate() {
                let Some(spill) = spill else { continue; };
                let Some((linked, refined)) = spill.identity.linked(identity, value) else { continue; };
                spill.identity = linked;
                spill.value = Value::Scalar(refined);
                for byte in 0..spill.width {
                    let current = &mut stack.bytes[slot * 8 + byte];
                    if current.is_some() {
                        let mut part = refined.alu(Alu::Rsh, Register::known((byte * 8) as u64), false);
                        part.coerce(8);
                        *current = Some(part);
                    }
                }
            }
        }
    }

    fn call(&mut self, continuation: usize, linux: bool) -> Result<(), Fault> {
        if self.calls.len() >= if linux { 7 } else { 8 } { return Err(Fault::CallDepth); }
        let current = self.stacks.last().ok_or(Fault::Unsupported)?.id;
        if !matches!(self.registers[10], Value::Pointer {
            memory: false, frame, low: 512, high: 512, ..
        } if frame == current) { return Err(Fault::Unsupported); }
        let mut saved = [Value::Unwritten; 5];
        saved.copy_from_slice(&self.registers[6..=10]);
        let mut identities = [Identity::NONE; 5];
        identities.copy_from_slice(&self.identities[6..=10]);
        self.calls.push(CallFrame { continuation, saved, identities });
        self.next_frame = self.next_frame.checked_add(1).ok_or(Fault::Budget)?;
        self.stacks.push(Stack::new(self.next_frame));
        self.registers[10] = Value::Pointer { memory: false, frame: self.next_frame,
            low: 512, high: 512, offset: PointerOffset::initial(0) };
        self.identities[10] = Identity::NONE;
        if linux {
            self.registers[0] = Value::Unwritten;
            self.registers[6..=9].fill(Value::Unwritten);
            self.identities[0] = Identity::NONE;
            self.identities[6..=9].fill(Identity::NONE);
        }
        Ok(())
    }

    fn return_to_caller(&mut self, linux: bool) -> Result<Option<usize>, Fault> {
        if self.calls.is_empty() { return Ok(None); }
        if linux && matches!(self.registers[0], Value::Pointer { memory: false, .. }) {
            return Err(Fault::PointerReturn);
        }
        let frame = self.calls.pop().ok_or(Fault::Unsupported)?;
        self.stacks.pop();
        self.registers[6..=10].copy_from_slice(&frame.saved);
        self.identities[6..=10].copy_from_slice(&frame.identities);
        if linux {
            self.registers[1..=5].fill(Value::Unwritten);
            self.identities[1..=5].fill(Identity::NONE);
        }
        Ok(Some(frame.continuation))
    }

    fn cleanup(&mut self, live: u128) {
        // Linux numbers the half nearest FP first. In this byte array it
        // occupies offsets 4..8 of a spill, hence the reversed pair below.
        let Some(stack) = self.stacks.last_mut() else { return; };
        for slot in 0..64 {
            let far_live = live & (1 << (slot * 2)) != 0;
            let near_live = live & (1 << (slot * 2 + 1)) != 0;
            if far_live && near_live { continue; }
            if !far_live && near_live && let Some(spill) = stack.spills[slot] {
                match spill.value {
                    // Pointer metadata survives a half-slot cleanup so a
                    // partial pointer fill keeps its original width rule.
                    Value::Pointer { .. } => continue,
                    Value::Scalar(value) if value.umax() == 0 => continue,
                    Value::Scalar(_) => {
                        for byte in &mut stack.bytes[slot * 8 + 4..slot * 8 + 8] {
                            if byte.is_some() { *byte = Some(Register::urange(0, 255)); }
                        }
                        stack.spills[slot] = None;
                    }
                    Value::Unwritten => {}
                }
            }
            if !far_live {
                stack.bytes[slot * 8..slot * 8 + 4].fill(None);
                stack.spills[slot] = None;
            }
            if !near_live { stack.bytes[slot * 8 + 4..slot * 8 + 8].fill(None); }
        }
    }
}

fn width(word: u64) -> usize {
    match word as u8 & 0x18 { 0 => 4, 8 => 2, 16 => 1, _ => 8 }
}

fn halves(address: usize, size: usize) -> u128 {
    let mut mask = 0;
    for byte in address..address + size { mask |= 1 << (byte / 4); }
    mask
}

fn successors(program: &[u64], pc: usize) -> Vec<usize> {
    let word = program[pc];
    let opcode = word as u8;
    let next = pc + if opcode == 0x18 { 2 } else { 1 };
    if opcode == 0x95 { return vec![]; }
    if machine::local_call(word) {
        return [next, (next as i64 + (word >> 32) as i32 as i64) as usize]
            .into_iter().filter(|&target| target < program.len()).collect();
    }
    if matches!(opcode & 7, 5 | 6) {
        let target = (next as i64 + machine::jump_displacement(word)) as usize;
        if matches!(opcode, 0x05 | 0x06) { return vec![target]; }
        return vec![next, target];
    }
    vec![next]
}

fn checkpoints(program: &[u64]) -> Vec<bool> {
    let mut result = vec![false; program.len()];
    let mut pc = 0;
    while pc < program.len() {
        let word = program[pc];
        let opcode = word as u8;
        if matches!(opcode & 7, 5 | 6) && opcode != 0x95 {
            let displacement = if machine::local_call(word) { (word >> 32) as i32 as i64 }
                else { machine::jump_displacement(word) };
            let target = (pc as i64 + 1 + displacement) as usize;
            if let Some(checkpoint) = result.get_mut(target) { *checkpoint = true; }
            if !matches!(opcode, 0x05 | 0x06) { result[pc] = true; }
        }
        pc += if opcode == 0x18 { 2 } else { 1 };
    }
    result
}

fn liveness(program: &[u64]) -> Result<Vec<u128>, Fault> {
    let mut live = vec![0; program.len()];
    let mut pcs = Vec::new();
    let mut pc = 0;
    while pc < program.len() {
        pcs.push(pc);
        pc += if program[pc] as u8 == 0x18 { 2 } else { 1 };
    }
    // This entry point currently closes forward CFGs. Back edges retain an
    // open result until the instruction-domain loop state converges.
    for &pc in &pcs {
        let opcode = program[pc] as u8;
        if matches!(opcode & 7, 1 | 2 | 3) && opcode & 0xe0 != 0x60 {
            // Atomic reads and conditional writes need their own byte
            // liveness transfer before this open-input walk can use them.
            return Err(Fault::Unsupported);
        }
        if !machine::local_call(program[pc])
            && successors(program, pc).iter().any(|&next| next <= pc)
        {
            return Err(Fault::Unsupported);
        }
    }
    for &pc in pcs.iter().rev() {
        let word = program[pc];
        let opcode = word as u8;
        let class = opcode & 7;
        // Caller liveness follows its continuation. Callee R10 names a
        // different stack; its own entry starts a separate byte walk.
        let successors = if machine::local_call(word) { vec![pc + 1] }
            else { successors(program, pc) };
        let mut value = successors.iter().fold(0, |v, &next| v | live.get(next).copied().unwrap_or(0));
        if matches!(class, 1 | 2 | 3) {
            let base = if class == 1 { word >> 12 & 15 } else { word >> 8 & 15 };
            if base == 10 {
                let address = 512 + (word >> 16) as i16 as i64;
                let size = width(word);
                if address < 0 || address + size as i64 > 512 {
                    return Err(Fault::MemoryBounds);
                }
                let address = address as usize;
                if class == 1 { value |= halves(address, size); }
                else {
                    for half in 0..128 {
                        if address <= half * 4 && half * 4 + 4 <= address + size {
                            value &= !(1 << half);
                        }
                    }
                }
            }
        }
        live[pc] = value;
    }
    Ok(live)
}

fn scalar(value: Value) -> Result<Register, Fault> {
    match value { Value::Scalar(value) => Ok(value), _ => Err(Fault::Unsupported) }
}

fn immediate(word: u64) -> Register {
    let value = (word >> 32) as i32;
    Register::known(if matches!(word as u8 & 7, 4 | 6) { value as u32 as u64 } else { value as i64 as u64 })
}

fn source(state: &State, word: u64) -> Result<Value, Fault> {
    if word as u8 & 8 != 0 { state.read((word >> 12 & 15) as usize) }
    else { Ok(Value::Scalar(immediate(word))) }
}

fn alu(state: &mut State, word: u64, linux: bool) -> Result<(), Failure> {
    let opcode = word as u8;
    let operation = opcode & 0xf0;
    let narrow = opcode & 7 == 4;
    let dst = (word >> 8 & 15) as usize;
    let right = source(state, word)?;
    if operation == 0xb0 {
        let offset = (word >> 16) as i16;
        if offset != 0 {
            let mut value = scalar(right)?;
            if narrow {
                value.coerce_subreg_sx(offset as u32 / 8);
                value.zext();
                value.sync();
            } else {
                value.coerce_sx(offset as u32 / 8);
            }
            return state.write(dst, Value::Scalar(value), linux).map_err(Into::into);
        }
        let identity = if opcode & 8 != 0
            && matches!(right, Value::Scalar(value) if !narrow || value.umax() <= u32::MAX as u64)
        { state.copy_identity((word >> 12 & 15) as usize)? } else { Identity::NONE };
        let value = if narrow {
            let mut value = scalar(right)?; value.coerce(32); Value::Scalar(value)
        } else { right };
        state.write(dst, value, linux)?;
        state.identities[dst] = identity;
        return Ok(());
    }
    let left = state.read(dst)?;
    let (left, right) = if operation == 0 && matches!(right, Value::Pointer { .. }) {
        (right, left)
    } else { (left, right) };
    if let Value::Pointer { memory, frame, low, high, offset } = left {
        if narrow || !matches!(operation, 0 | 0x10) { return Err(Fault::Unsupported.into()); }
        if linux && !memory && operation == 0x10 { return Err(Fault::StackSubtraction.into()); }
        let right = scalar(right)?;
        let offset = if linux { offset.step(right, operation == 0x10)? } else { offset };
        let (a, b) = (i128::from(right.smin()), i128::from(right.smax()));
        let (low, high) = if operation == 0 { (low + a, high + b) } else { (low - b, high - a) };
        return state.write(dst, Value::Pointer { memory, frame, low, high, offset }, linux).map_err(Into::into);
    }
    let left = scalar(left)?;
    let mut right = scalar(right)?;
    if linux && opcode & 8 == 0 {
        let imm = (word >> 32) as i32;
        if matches!(operation, 0x30 | 0x90) && imm == 0 { return Err(Fault::ImmediateZero.into()); }
        if matches!(operation, 0x60 | 0x70 | 0xc0) && (imm < 0 || imm >= if narrow { 32 } else { 64 }) {
            return Err(Fault::Shift.into());
        }
    }
    if !linux && matches!(operation, 0x60 | 0x70 | 0xc0) {
        right = right.alu(Alu::And, Register::known(if narrow { 31 } else { 63 }), false);
    }
    let identity = if matches!(operation, 0 | 0x10)
        && !(opcode & 8 != 0 && (word >> 12 & 15) as usize == dst)
        && (!narrow || left.umax() <= u32::MAX as u64)
    {
        let constant = if narrow {
            let bits = right.var_off.truncate(32);
            bits.is_const().then_some(i64::from(bits.value as i32))
        } else {
            right.var_off.is_const().then_some(right.var_off.value as i64)
                .filter(|value| i32::try_from(*value).is_ok())
        };
        let delta = constant.and_then(|value| {
            if operation == 0x10 { i32::try_from(value).ok()?.checked_neg().map(i64::from) }
            else { Some(value) }
        });
        delta.map_or(Identity::NONE, |delta| state.identities[dst].shifted(delta, if narrow { 32 } else { 64 }))
    } else { Identity::NONE };
    let value = if left.umin() == left.umax() && right.umin() == right.umax() {
        let oversized = linux && matches!(operation, 0x60 | 0x70 | 0xc0)
            && right.umax() >= if narrow { 32 } else { 64 };
        if oversized { Register::UNKNOWN } else {
            Register::known(machine::scalar_alu(opcode, (word >> 16) as i16 == 1,
                left.umin(), right.umin())?)
        }
    } else if operation == 0x80 {
        left.neg(narrow)
    } else {
        let op = match operation {
            0 => Alu::Add, 0x10 => Alu::Sub, 0x20 => Alu::Mul,
            0x30 => if (word >> 16) as i16 == 1 { Alu::SignedDiv } else { Alu::Div },
            0x40 => Alu::Or, 0x50 => Alu::And, 0x60 => Alu::Lsh, 0x70 => Alu::Rsh,
            0x90 => if (word >> 16) as i16 == 1 { Alu::SignedMod } else { Alu::Mod },
            0xa0 => Alu::Xor, 0xc0 => Alu::Arsh, _ => return Err(Fault::Unsupported.into()),
        };
        left.alu(op, right, narrow)
    };
    state.write(dst, Value::Scalar(value), linux)?;
    state.identities[dst] = identity;
    Ok(())
}

fn access(state: &mut State, word: u64, memory_size: u64, memory_alignment: u64, linux: bool) -> Result<(), Fault> {
    let class = word as u8 & 7;
    let dst = (word >> 8 & 15) as usize;
    let src = (word >> 12 & 15) as usize;
    let base = if class == 1 { src } else { dst };
    let Value::Pointer { memory, frame, low, high, .. } = state.read(base)? else { return Err(Fault::ScalarAddress); };
    let offset = i128::from((word >> 16) as i16);
    let (low, high) = (low + offset, high + offset);
    let size = width(word);
    if low < 0 || high + size as i128 > i128::from(if memory { memory_size } else { 512 }) {
        return Err(Fault::MemoryBounds);
    }
    if memory {
        if class != 1 { return Err(Fault::ReadOnly); }
        // The caller supplies its allocation's current alignment. A byte
        // view alone supplies one; the encoded width keeps its own demand.
        if linux && (memory_alignment < size as u64 || low != high) {
            return Err(Fault::Unsupported);
        }
        if linux && low % size as i128 != 0 { return Err(Fault::Alignment); }
        return state.write(dst, Value::Scalar(Register::urange(0,
            if size == 8 { u64::MAX } else { (1 << (size * 8)) - 1 })), linux);
    }
    // The liveness pass closes direct frame offsets. Aliased frame accesses
    // keep an open result instead of manufacturing a dead-half mask.
    if base != 10 || low != high { return Err(Fault::Unsupported); }
    let stack = state.stacks.iter().position(|stack| stack.id == frame)
        .ok_or(Fault::MemoryBounds)?;
    let address = low as usize;
    if linux && address % size != 0 { return Err(Fault::Alignment); }
    if class == 1 {
        if state.stacks[stack].bytes[address..address + size].iter().any(Option::is_none) {
            return Err(Fault::UnwrittenMemory);
        }
        if let Some(spill) = state.stacks[stack].spills[address / 8] {
            if let Value::Pointer { .. } = spill.value {
                if size != 8 || address % 8 != 0 { return Err(Fault::FillWidth); }
                return state.write(dst, spill.value, linux);
            }
            if address % 8 == 0 && size <= spill.width {
                let mut value = scalar(spill.value)?;
                let fits = size == 8 || value.umax() < (1_u64 << (size * 8));
                value.coerce((size * 8) as u32);
                state.write(dst, Value::Scalar(value), linux)?;
                if fits { state.identities[dst] = spill.identity; }
                return Ok(());
            }
            if linux && let Value::Scalar(value) = spill.value && value.umax() != 0 {
                return state.write(dst, Value::Scalar(Register::urange(0,
                    if size == 8 { u64::MAX } else { (1 << (size * 8)) - 1 })), linux);
            }
        }
        let mut value = Register::known(0);
        for index in 0..size {
            let byte = state.stacks[stack].bytes[address + index].ok_or(Fault::UnwrittenMemory)?;
            value = value.alu(Alu::Or,
                byte.alu(Alu::Lsh, Register::known((index * 8) as u64), false), false);
        }
        state.write(dst, Value::Scalar(value), linux)
    } else {
        let value = if class == 2 { Value::Scalar(Register::known((word >> 32) as i32 as i64 as u64)) }
            else { state.read(src)? };
        if (size != 8 || address % 8 != 0)
            && (address..address + size).any(|byte| state.stacks[stack].spills[byte / 8]
                .is_some_and(|spill| matches!(spill.value, Value::Pointer { .. })))
        { return Err(Fault::Unsupported); }
        if matches!(value, Value::Pointer { .. }) && (size != 8 || address % 8 != 0) {
            return Err(Fault::Unsupported);
        }
        let identity = if class == 3 && address % 8 == 0
            && matches!(value, Value::Scalar(scalar) if size == 8 || scalar.umax() < (1_u64 << (size * 8)))
        { state.copy_identity(src)? } else { Identity::NONE };
        for index in 0..size {
            state.stacks[stack].spills[(address + index) / 8] = None;
            state.stacks[stack].bytes[address + index] = Some(match value {
                Value::Scalar(value) => {
                    let mut byte = value.alu(Alu::Rsh, Register::known((index * 8) as u64), false);
                    byte.coerce(8); byte
                }
                _ => Register::urange(0, 255),
            });
        }
        if address % 8 == 0 {
            state.stacks[stack].spills[address / 8] = Some(Spill { value, width: size, identity });
        }
        Ok(())
    }
}

fn run(program: &[u64], scalar_input: Register, memory_size: u64, memory_alignment: u64, linux: bool) -> Result<Register, Failure> {
    machine::encoding_for(program, true)?;
    machine::subprograms(program, linux)?;
    if program.len() > 4096 { return Err(Fault::Budget.into()); }
    let live = liveness(program)?;
    let checkpoints = checkpoints(program);
    let mut state = State { registers: [Value::Unwritten; 11], identities: [Identity::NONE; 11],
        next_identity: 0, next_frame: 0, stacks: vec![Stack::new(0)], calls: Vec::new() };
    state.registers[0] = Value::Scalar(scalar_input);
    state.registers[10] = Value::Pointer { memory: false, frame: 0, low: 512, high: 512,
        offset: PointerOffset::initial(0) };
    let mut pending = vec![(0, state)];
    let mut steps = 0;
    let mut result: Option<Register> = None;
    while let Some((mut pc, mut state)) = pending.pop() {
        loop {
            steps += 1;
            if steps > 65536 { return Err(Fault::Budget.into()); }
            let word = *program.get(pc).ok_or(Fault::ControlFlow)?;
            if linux && checkpoints[pc] { state.cleanup(live[pc]); }
            let opcode = word as u8;
            let dst = (word >> 8 & 15) as usize;
            let src = (word >> 12 & 15) as usize;
            let mut next = pc + 1;
            match opcode & 7 {
                4 | 7 => alu(&mut state, word, linux)?,
                0 => {
                    let high = program[next];
                    let value = if src == 2 {
                        let offset = i128::from(high >> 32);
                        Value::Pointer { memory: true, frame: 0, low: offset, high: offset,
                            offset: PointerOffset::initial(high >> 32) }
                    } else { Value::Scalar(Register::known(word >> 32 | high & 0xffff_ffff_0000_0000)) };
                    state.write(dst, value, linux)?;
                    next += 1;
                }
                1 | 2 | 3 if opcode & 0xe0 == 0x60 => {
                    access(&mut state, word, memory_size, memory_alignment, linux)?;
                }
                5 | 6 if machine::local_call(word) => {
                    state.call(next, linux)?;
                    pc = (next as i64 + (word >> 32) as i32 as i64) as usize;
                    continue;
                }
                5 | 6 if opcode == 0x95 => {
                    if let Some(continuation) = state.return_to_caller(linux)? {
                        pc = continuation;
                        continue;
                    }
                    let value = match state.read(0)? {
                        Value::Scalar(value) => value,
                        _ => return Err(Fault::PointerReturn.into()),
                    };
                    result = Some(result.map_or(value, |prior| prior.union(value, false)));
                    break;
                }
                5 | 6 => {
                    let target = (next as i64 + machine::jump_displacement(word)) as usize;
                    if matches!(opcode, 0x05 | 0x06) { pc = target; continue; }
                    let left = scalar(state.read(dst)?)?;
                    let right = scalar(source(&state, word)?)?;
                    let narrow = opcode & 7 == 6;
                    let (taken, branch_values, next_values) = if opcode & 0xf0 == 0x40 {
                        let masked = left.alu(Alu::And, right, narrow);
                        let taken = if masked.umax() == 0 { Some(false) }
                            else if masked.umin() > 0 { Some(true) } else { None };
                        let refine = |nonzero| {
                            let mask = |value: Register| {
                                let bits = if narrow { value.var_off.truncate(32) } else { value.var_off };
                                bits.is_const().then_some(bits.value)
                            };
                            (mask(right).map_or(left, |mask| left.jset(mask, nonzero, narrow)),
                             mask(left).map_or(right, |mask| right.jset(mask, nonzero, narrow)))
                        };
                        (taken, refine(true), refine(false))
                    } else {
                        let jump = match opcode & 0xf0 {
                            0x10 => Jump::Eq, 0x20 => Jump::Gt, 0x30 => Jump::Ge,
                            0x50 => Jump::Ne, 0x60 => Jump::Sgt, 0x70 => Jump::Sge,
                            0xa0 => Jump::Lt, 0xb0 => Jump::Le, 0xc0 => Jump::Slt, 0xd0 => Jump::Sle,
                            _ => return Err(Fault::Unsupported.into()),
                        };
                        let same = opcode & 8 != 0 && (dst == src
                            || state.identities[dst].id != 0
                                && state.identities[dst] == state.identities[src]);
                        let taken = if same {
                            Some(matches!(jump, Jump::Eq | Jump::Ge | Jump::Le | Jump::Sge | Jump::Sle))
                        } else { left.branch_taken(right, jump, narrow) };
                        (taken,
                         Register::refine(left, right, jump, narrow),
                         Register::refine(left, right, jump.reverse(), narrow))
                    };
                    if taken != Some(false) {
                        let mut branch = state.clone();
                        let (a, b) = branch_values;
                        branch.refine_register(dst, a);
                        if opcode & 8 != 0 { branch.refine_register(src, b); }
                        pending.push((target, branch));
                    }
                    if taken == Some(true) { break; }
                    let (a, b) = next_values;
                    state.refine_register(dst, a);
                    if opcode & 8 != 0 { state.refine_register(src, b); }
                }
                _ => return Err(Fault::Unsupported.into()),
            }
            pc = next;
        }
    }
    result.ok_or(Fault::Unsupported.into())
}

pub(super) fn analyze(program: &[u64], scalar: Register, memory_size: u64, memory_alignment: u64, linux: bool) -> Result<Register, Failure> {
    let outcome = run(program, scalar, memory_size, memory_alignment, linux);
    if linux { outcome } else {
        // A failed abstract runtime range carries an open result. Kernel
        // rejection and an executable counterexample are separate facts.
        outcome.map_err(|_| Fault::Unsupported.into())
    }
}
