//! Encoded programs with an open scalar and one read-only allocation.

use super::machine::{self, Fault};
use super::super::register::{Alu, Jump, Register};

#[derive(Clone, Copy)]
enum Value {
    Unwritten,
    Scalar(Register),
    Pointer { memory: bool, low: i128, high: i128 },
}

#[derive(Clone, Copy)]
struct Spill { value: Value, width: usize }

#[derive(Clone)]
struct State {
    registers: [Value; 11],
    bytes: [Option<Register>; 512],
    spills: [Option<Spill>; 64],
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
        Ok(())
    }

    fn cleanup(&mut self, live: u128) {
        // Linux numbers the half nearest FP first. In this byte array it
        // occupies offsets 4..8 of a spill, hence the reversed pair below.
        for slot in 0..64 {
            let far_live = live & (1 << (slot * 2)) != 0;
            let near_live = live & (1 << (slot * 2 + 1)) != 0;
            if far_live && near_live { continue; }
            if !far_live && near_live && let Some(spill) = self.spills[slot] {
                match spill.value {
                    // Pointer metadata survives a half-slot cleanup so a
                    // partial pointer fill keeps its original width rule.
                    Value::Pointer { .. } => continue,
                    Value::Scalar(value) if value.umax() == 0 => continue,
                    Value::Scalar(_) => {
                        for byte in &mut self.bytes[slot * 8 + 4..slot * 8 + 8] {
                            if byte.is_some() { *byte = Some(Register::urange(0, 255)); }
                        }
                        self.spills[slot] = None;
                    }
                    Value::Unwritten => {}
                }
            }
            if !far_live {
                self.bytes[slot * 8..slot * 8 + 4].fill(None);
                self.spills[slot] = None;
            }
            if !near_live { self.bytes[slot * 8 + 4..slot * 8 + 8].fill(None); }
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
    if matches!(opcode & 7, 5 | 6) {
        let target = (next as i64 + (word >> 16) as i16 as i64) as usize;
        if opcode == 5 { return vec![target]; }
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
            let target = (pc as i64 + 1 + (word >> 16) as i16 as i64) as usize;
            result[target] = true;
            if opcode != 5 { result[pc] = true; }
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
        if successors(program, pc).iter().any(|&next| next <= pc) {
            return Err(Fault::Unsupported);
        }
    }
    for &pc in pcs.iter().rev() {
        let word = program[pc];
        let opcode = word as u8;
        let class = opcode & 7;
        let mut value = successors(program, pc).iter().fold(0, |v, &next| v | live[next]);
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

fn alu(state: &mut State, word: u64, linux: bool) -> Result<(), Fault> {
    let opcode = word as u8;
    let operation = opcode & 0xf0;
    let narrow = opcode & 7 == 4;
    let dst = (word >> 8 & 15) as usize;
    let right = source(state, word)?;
    if operation == 0xb0 {
        let value = if narrow {
            let mut value = scalar(right)?; value.coerce(32); Value::Scalar(value)
        } else { right };
        return state.write(dst, value, linux);
    }
    let left = state.read(dst)?;
    if let Value::Pointer { memory, low, high } = left {
        if narrow || !matches!(operation, 0 | 0x10) { return Err(Fault::Unsupported); }
        if linux && !memory && operation == 0x10 { return Err(Fault::StackSubtraction); }
        let right = scalar(right)?;
        let (a, b) = (i128::from(right.smin()), i128::from(right.smax()));
        let (low, high) = if operation == 0 { (low + a, high + b) } else { (low - b, high - a) };
        return state.write(dst, Value::Pointer { memory, low, high }, linux);
    }
    let left = scalar(left)?;
    let mut right = scalar(right)?;
    if linux && opcode & 8 == 0 {
        let imm = (word >> 32) as i32;
        if matches!(operation, 0x30 | 0x90) && imm == 0 { return Err(Fault::ImmediateZero); }
        if matches!(operation, 0x60 | 0x70 | 0xc0) && (imm < 0 || imm >= if narrow { 32 } else { 64 }) {
            return Err(Fault::Shift);
        }
    }
    if !linux && matches!(operation, 0x60 | 0x70 | 0xc0) {
        right = right.alu(Alu::And, Register::known(if narrow { 31 } else { 63 }), false);
    }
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
            0xa0 => Alu::Xor, 0xc0 => Alu::Arsh, _ => return Err(Fault::Unsupported),
        };
        left.alu(op, right, narrow)
    };
    state.write(dst, Value::Scalar(value), linux)
}

fn access(state: &mut State, word: u64, memory_size: u64, linux: bool) -> Result<(), Fault> {
    let class = word as u8 & 7;
    let dst = (word >> 8 & 15) as usize;
    let src = (word >> 12 & 15) as usize;
    let base = if class == 1 { src } else { dst };
    let Value::Pointer { memory, low, high } = state.read(base)? else { return Err(Fault::ScalarAddress); };
    let offset = i128::from((word >> 16) as i16);
    let (low, high) = (low + offset, high + offset);
    let size = width(word);
    if low < 0 || high + size as i128 > i128::from(if memory { memory_size } else { 512 }) {
        return Err(Fault::MemoryBounds);
    }
    if memory {
        if class != 1 { return Err(Fault::ReadOnly); }
        // The input reference promises byte alignment. Wider input loads
        // retain an open alignment result until that alignment is supplied.
        if linux && size > 1 { return Err(Fault::Unsupported); }
        return state.write(dst, Value::Scalar(Register::urange(0,
            if size == 8 { u64::MAX } else { (1 << (size * 8)) - 1 })), linux);
    }
    // The liveness pass closes direct frame offsets. Aliased frame accesses
    // keep an open result instead of manufacturing a dead-half mask.
    if base != 10 || low != high { return Err(Fault::Unsupported); }
    let address = low as usize;
    if linux && address % size != 0 { return Err(Fault::Alignment); }
    if class == 1 {
        if state.bytes[address..address + size].iter().any(Option::is_none) {
            return Err(Fault::UnwrittenMemory);
        }
        if let Some(spill) = state.spills[address / 8] {
            if let Value::Pointer { .. } = spill.value {
                if size != 8 || address % 8 != 0 { return Err(Fault::FillWidth); }
                return state.write(dst, spill.value, linux);
            }
            if address % 8 == 0 && size <= spill.width {
                let mut value = scalar(spill.value)?;
                value.coerce((size * 8) as u32);
                return state.write(dst, Value::Scalar(value), linux);
            }
            if linux && let Value::Scalar(value) = spill.value && value.umax() != 0 {
                return state.write(dst, Value::Scalar(Register::urange(0,
                    if size == 8 { u64::MAX } else { (1 << (size * 8)) - 1 })), linux);
            }
        }
        let mut value = Register::known(0);
        for index in 0..size {
            let byte = state.bytes[address + index].ok_or(Fault::UnwrittenMemory)?;
            value = value.alu(Alu::Or,
                byte.alu(Alu::Lsh, Register::known((index * 8) as u64), false), false);
        }
        state.write(dst, Value::Scalar(value), linux)
    } else {
        let value = if class == 2 { Value::Scalar(Register::known((word >> 32) as i32 as i64 as u64)) }
            else { state.read(src)? };
        if (size != 8 || address % 8 != 0)
            && (address..address + size).any(|byte| state.spills[byte / 8]
                .is_some_and(|spill| matches!(spill.value, Value::Pointer { .. })))
        { return Err(Fault::Unsupported); }
        if matches!(value, Value::Pointer { .. }) && (size != 8 || address % 8 != 0) {
            return Err(Fault::Unsupported);
        }
        for index in 0..size {
            state.spills[(address + index) / 8] = None;
            state.bytes[address + index] = Some(match value {
                Value::Scalar(value) => {
                    let mut byte = value.alu(Alu::Rsh, Register::known((index * 8) as u64), false);
                    byte.coerce(8); byte
                }
                _ => Register::urange(0, 255),
            });
        }
        if address % 8 == 0 { state.spills[address / 8] = Some(Spill { value, width: size }); }
        Ok(())
    }
}

fn run(program: &[u64], scalar_input: Register, memory_size: u64, linux: bool) -> Result<Register, Fault> {
    machine::encoding_for(program, true)?;
    if program.len() > 4096 { return Err(Fault::Budget); }
    let live = liveness(program)?;
    let checkpoints = checkpoints(program);
    let mut state = State { registers: [Value::Unwritten; 11], bytes: [None; 512], spills: [None; 64] };
    state.registers[0] = Value::Scalar(scalar_input);
    state.registers[10] = Value::Pointer { memory: false, low: 512, high: 512 };
    let mut pending = vec![(0, state)];
    let mut steps = 0;
    let mut result: Option<Register> = None;
    while let Some((mut pc, mut state)) = pending.pop() {
        loop {
            steps += 1;
            if steps > 65536 { return Err(Fault::Budget); }
            if linux && checkpoints[pc] { state.cleanup(live[pc]); }
            let word = program[pc];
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
                        Value::Pointer { memory: true, low: offset, high: offset }
                    } else { Value::Scalar(Register::known(word >> 32 | high & 0xffff_ffff_0000_0000)) };
                    state.write(dst, value, linux)?;
                    next += 1;
                }
                1 | 2 | 3 => access(&mut state, word, memory_size, linux)?,
                5 | 6 if opcode == 0x95 => {
                    let value = match state.read(0)? {
                        Value::Scalar(value) => value,
                        _ => return Err(Fault::PointerReturn),
                    };
                    result = Some(result.map_or(value, |prior| prior.union(value, false)));
                    break;
                }
                5 | 6 => {
                    let target = (next as i64 + (word >> 16) as i16 as i64) as usize;
                    if opcode == 5 { pc = target; continue; }
                    let jump = match opcode & 0xf0 {
                        0x10 => Jump::Eq, 0x20 => Jump::Gt, 0x30 => Jump::Ge,
                        0x50 => Jump::Ne, 0x60 => Jump::Sgt, 0x70 => Jump::Sge,
                        0xa0 => Jump::Lt, 0xb0 => Jump::Le, 0xc0 => Jump::Slt, 0xd0 => Jump::Sle,
                        _ => return Err(Fault::Unsupported),
                    };
                    let left = scalar(state.read(dst)?)?;
                    let right = scalar(source(&state, word)?)?;
                    let narrow = opcode & 7 == 6;
                    let taken = left.branch_taken(right, jump, narrow);
                    if taken != Some(false) {
                        let mut branch = state.clone();
                        let (a, b) = Register::refine(left, right, jump, narrow);
                        branch.registers[dst] = Value::Scalar(a);
                        if opcode & 8 != 0 { branch.registers[src] = Value::Scalar(b); }
                        pending.push((target, branch));
                    }
                    if taken == Some(true) { break; }
                    let (a, b) = Register::refine(left, right, jump.reverse(), narrow);
                    state.registers[dst] = Value::Scalar(a);
                    if opcode & 8 != 0 { state.registers[src] = Value::Scalar(b); }
                }
                _ => return Err(Fault::Unsupported),
            }
            pc = next;
        }
    }
    result.ok_or(Fault::Unsupported)
}

pub(super) fn analyze(program: &[u64], scalar: Register, memory_size: u64, linux: bool) -> Result<Register, Fault> {
    let outcome = run(program, scalar, memory_size, linux);
    if linux { outcome } else {
        // A failed abstract runtime range carries an open result. Kernel
        // rejection and an executable counterexample are separate facts.
        outcome.map_err(|_| Fault::Unsupported)
    }
}
