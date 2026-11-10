//! The eBPF spelling of every PolyASM instruction.
//!
//! A base instruction loads its operands from their slots into `r0` to `r3`,
//! applies the eBPF instructions of its operation and stores the answer into
//! the slot of its target. A 32-bit value takes the 32-bit classes, so the
//! upper half of every 32-bit register holds zero. Slot 0 of every frame
//! holds the address of the exchange area, and `r6` holds the address of
//! linear memory.

use ::alloc::vec::Vec;
use ::core::mem::take;

use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Label, Register, Type,
        Unary, Value,
    },
    machine::Emitter,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, SplitPrimitive, U64Primitive},
};

use crate::{
    EbpfMachine, Target, Text,
    consts::{
        ADD, ALU, ALU64, AND, AREA, ARSH, ATOMIC, B, CALL, CMPXCHG, COUNT, DIV,
        DW, EXIT, FETCH, H, JA, JEQ, JGE, JGT, JLE, JLT, JMP, JMP32, JNE, JSET,
        JSGE, JSGT, JSLE, JSLT, LDDW, LDX, LSH, MEM, MOD, MOV, MUL, NEG, OR,
        PSEUDO_CALL, PSEUDO_MAP, R0, R1, R2, R3, R6, R10, RSH, SLOTS, ST, STX,
        SUB, W, X, XCHG, XOR,
    },
};

/// Writes every instruction as eBPF words over the frame of the open record,
/// each bulk move of linear memory through its default body.
impl Emitter for EbpfMachine {
    fn register(&mut self, ty: Type) -> Register {
        let index = self.text.registers;
        self.text.registers = index.saturating_add(1);
        Register { index, ty }
    }

    fn label(&mut self) -> Label {
        let label = Label(self.text.labels);
        self.text.labels = label.0.saturating_add(1);
        label
    }

    fn emit_label(&mut self, label: Label) -> Result<()> {
        self.text.reached = true;
        self.text.landings.insert(label.0, self.text.words.len());
        Ok(())
    }

    fn emit_jump(&mut self, to: Label) -> Result<()> {
        self.jump(JMP | JA, [0, 0], 0, Target::Label(to));
        self.text.reached = false;
        Ok(())
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        self.get(R1, condition)?;
        self.jump(JMP | JNE, [R1, 0], 0, Target::Label(to));
        Ok(())
    }

    fn emit_switch(
        &mut self,
        index: Register,
        targets: &[Label],
        default: Label,
    ) -> Result<()> {
        let Ok(count) = i32::try_from(targets.len()) else {
            bail!(InvalidInput, "a switch spans {} targets", targets.len())
        };
        self.get(R1, index)?;
        for (k, &to) in (0..count).zip(targets) {
            self.jump(JMP | JEQ, [R1, 0], k, Target::Label(to));
        }
        self.emit_jump(default)
    }

    fn emit_call(
        &mut self,
        record: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        self.pass(arguments)?;
        if self.text.reached {
            self.text.calls.push((self.text.words.len(), record));
        }
        // call record; r2 = the stop word; leave where it holds a value
        self.put(JMP | CALL, [0, PSEUDO_CALL], 0, 0);
        self.put(LDX | MEM | DW, [R1, R10], AREA, 0);
        self.put(LDX | MEM | DW, [R2, R1], 0, 0);
        self.jump(JMP | JNE, [R2, 0], 0, Target::Leave);
        self.receive(results)
    }

    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        self.pass(values)?;
        match values.first() {
            Some(&first) => self.get(R0, first)?,
            None => self.put(ALU64 | MOV, [R0, 0], 0, 0),
        }
        self.put(JMP | EXIT, [0, 0], 0, 0);
        self.text.reached = false;
        Ok(())
    }

    fn emit_trap(&mut self) -> Result<()> {
        self.jump(JMP | JA, [0, 0], 0, Target::Trap);
        self.text.reached = false;
        Ok(())
    }

    fn emit_const(&mut self, to: Register, value: Value) -> Result<()> {
        let bits = match value {
            Value::I32(bits) | Value::F32(bits) => u64::from(bits),
            Value::I64(bits) | Value::F64(bits) => bits,
        };
        self.constant(R1, value.ty(), bits);
        self.set(to, R1)
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        self.get(R1, from)?;
        self.set(to, R1)
    }

    fn emit_select(
        &mut self,
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Result<()> {
        // r1 = then, and otherwise where the condition holds zero
        self.get(R1, then)?;
        self.get(R2, condition)?;
        self.put(JMP | JNE, [R2, 0], 1, 0);
        self.get(R1, otherwise)?;
        self.set(to, R1)
    }

    fn emit_unary(
        &mut self,
        op: Unary,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let ty = from.ty;
        let (class, _, bits) = self::class(ty)?;
        self.get(R1, from)?;
        match op {
            Unary::Clz => {
                // r1 |= r1 >> k smears the highest one bit down, and the
                // complement holds a one at each leading zero
                let shifts = [1, 2, 4, 8, 16, 32].into_iter();
                for shift in shifts.filter(|&shift| shift < bits) {
                    self.put(class | X | MOV, [R2, R1], 0, 0);
                    self.put(class | RSH, [R2, 0], 0, shift);
                    self.put(class | X | OR, [R1, R2], 0, 0);
                }
                self.put(class | XOR, [R1, 0], 0, -1);
                self.count(class, bits);
            }
            Unary::Ctz => {
                // r1 = (r1 & -r1) - 1 holds a one at each trailing zero
                self.put(class | X | MOV, [R2, R1], 0, 0);
                self.put(class | NEG, [R2, 0], 0, 0);
                self.put(class | X | AND, [R1, R2], 0, 0);
                self.put(class | SUB, [R1, 0], 0, 1);
                self.count(class, bits);
            }
            Unary::Popcnt => self.count(class, bits),
            Unary::Eqz => {
                self.flag(JMP | JEQ, [R1, 0], 0);
                return self.set(to, R0);
            }
            Unary::Extend8S => self.put(class | X | MOV, [R1, R1], 8, 0),
            Unary::Extend16S => self.put(class | X | MOV, [R1, R1], 16, 0),
            Unary::Extend32S if bits == 64 => {
                self.put(ALU64 | X | MOV, [R1, R1], 32, 0);
            }
            _ => bail!(InvalidData, "{op:?} lies outside {ty:?}"),
        }
        self.set(to, R1)
    }

    fn emit_binary(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        let (class, jumps, bits) = self::class(ty)?;
        self.get(R1, a)?;
        self.get(R2, b)?;
        let shifts = [Binary::Shl, Binary::ShrS, Binary::ShrU, Binary::Rotl];
        if shifts.contains(&op) || op == Binary::Rotr {
            // a count of bits wraps at the bits of its type
            self.put(class | AND, [R2, 0], 0, bits - 1);
        }
        let (code, source, off) = match op {
            Binary::Add => (ADD, R2, 0),
            Binary::Sub => (SUB, R2, 0),
            Binary::Mul => (MUL, R2, 0),
            Binary::And => (AND, R2, 0),
            Binary::Or => (OR, R2, 0),
            Binary::Xor => (XOR, R2, 0),
            Binary::Shl => (LSH, R2, 0),
            Binary::ShrS => (ARSH, R2, 0),
            Binary::ShrU => (RSH, R2, 0),
            Binary::Rotl | Binary::Rotr => {
                // r1 = r1 << k | r1 >> (-k & (bits - 1)), the shifts swapped
                // for the right rotation
                let (first, second) = match op {
                    Binary::Rotl => (LSH, RSH),
                    _ => (RSH, LSH),
                };
                self.put(class | X | MOV, [R3, R1], 0, 0);
                self.put(class | X | first, [R1, R2], 0, 0);
                self.put(class | NEG, [R2, 0], 0, 0);
                self.put(class | AND, [R2, 0], 0, bits - 1);
                self.put(class | X | second, [R3, R2], 0, 0);
                (OR, R3, 0)
            }
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU => {
                // a zero divisor traps, and so does the quotient of the least
                // value by -1
                self.jump(jumps | JEQ, [R2, 0], 0, Target::Trap);
                if op == Binary::DivS {
                    self.constant(R3, ty, 1 << (bits - 1));
                    self.put(jumps | X | JNE, [R1, R3], 1, 0);
                    self.jump(jumps | JEQ, [R2, 0], -1, Target::Trap);
                }
                let code = match op {
                    Binary::DivS | Binary::DivU => DIV,
                    _ => MOD,
                };
                let signed = matches!(op, Binary::DivS | Binary::RemS);
                (code, R2, i16::from(signed))
            }
            _ => bail!(InvalidData, "{op:?} lies outside {ty:?}"),
        };
        self.put(class | X | code, [R1, source], off, 0);
        self.set(to, R1)
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        let (_, jumps, _) = self::class(ty)?;
        let code = match op {
            Compare::Eq => JEQ,
            Compare::Ne => JNE,
            Compare::LtS => JSLT,
            Compare::LtU => JLT,
            Compare::GtS => JSGT,
            Compare::GtU => JGT,
            Compare::LeS => JSLE,
            Compare::LeU => JLE,
            Compare::GeS => JSGE,
            Compare::GeU => JGE,
            _ => bail!(InvalidData, "{op:?} lies outside {ty:?}"),
        };
        self.get(R1, a)?;
        self.get(R2, b)?;
        self.flag(jumps | X | code, [R1, R2], 0);
        self.set(to, R0)
    }

    fn emit_convert(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        self.get(R1, from)?;
        match op {
            Convert::Wrap => self.put(ALU | X | MOV, [R1, R1], 0, 0),
            Convert::ExtendS => self.put(ALU64 | X | MOV, [R1, R1], 32, 0),
            Convert::ExtendU | Convert::Reinterpret => {}
            _ => bail!(Unsupported, "{op:?} lies outside this machine"),
        }
        self.set(to, R1)
    }

    fn emit_load(
        &mut self,
        to: Register,
        access: Access,
        signed: bool,
    ) -> Result<()> {
        let off = self.address(access)?;
        let size = self::size(access.bytes);
        if access.atomic {
            // a fully ordered fetch and add of zero
            self.put(ALU64 | MOV, [R2, 0], 0, 0);
            let imm = i32::from(ADD | FETCH);
            self.put(STX | ATOMIC | size, [R1, R2], off, imm);
        } else {
            self.put(LDX | MEM | size, [R2, R1], off, 0);
        }
        if signed {
            let from = 8 * i16::from(access.bytes.count());
            let (class, _, bits) = self::class(to.ty)?;
            if i32::from(from) < bits {
                self.put(class | X | MOV, [R2, R2], from, 0);
            }
        }
        self.set(to, R2)
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        let off = self.address(access)?;
        self.get(R2, from)?;
        // an atomic store is a fully ordered exchange
        let (mode, imm) = if access.atomic {
            (ATOMIC, i32::from(XCHG | FETCH))
        } else {
            (MEM, 0)
        };
        let size = self::size(access.bytes);
        self.put(STX | mode | size, [R1, R2], off, imm);
        Ok(())
    }

    fn emit_atomic(
        &mut self,
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    ) -> Result<()> {
        let off = self.address(Access {
            atomic: true,
            ..access
        })?;
        self.get(R2, value)?;
        if op == Atomic::Sub {
            self.put(ALU64 | NEG, [R2, 0], 0, 0);
        }
        let code = match op {
            Atomic::Add | Atomic::Sub => ADD,
            Atomic::And => AND,
            Atomic::Or => OR,
            Atomic::Xor => XOR,
            Atomic::Swap => XCHG,
        };
        let (size, imm) = (self::size(access.bytes), i32::from(code | FETCH));
        self.put(STX | ATOMIC | size, [R1, R2], off, imm);
        self.set(to, R2)
    }

    fn emit_exchange(
        &mut self,
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    ) -> Result<()> {
        let off = self.address(Access {
            atomic: true,
            ..access
        })?;
        self.get(R0, expected)?;
        self.get(R2, replacement)?;
        let (size, imm) =
            (self::size(access.bytes), i32::from(CMPXCHG | FETCH));
        self.put(STX | ATOMIC | size, [R1, R2], off, imm);
        self.set(to, R0)
    }

    fn emit_fence(&mut self) -> Result<()> {
        // a fully ordered fetch and add of zero on the stop word
        self.put(LDX | MEM | DW, [R1, R10], AREA, 0);
        self.put(ALU64 | MOV, [R2, 0], 0, 0);
        let imm = i32::from(ADD | FETCH);
        self.put(STX | ATOMIC | DW, [R1, R2], 0, imm);
        Ok(())
    }

    fn emit_global_get(&mut self, to: Register, global: u32) -> Result<()> {
        self.global(global)?;
        self.put(LDX | MEM | DW, [R2, R1], 0, 0);
        self.set(to, R2)
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        self.global(global)?;
        self.get(R2, from)?;
        self.put(STX | MEM | DW, [R1, R2], 0, 0);
        Ok(())
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        self.constant(R1, to.ty, self.pages);
        self.set(to, R1)
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        // linear memory keeps its size: zero pages answer the size, and every
        // other count all ones
        let (class, _, _) = self::class(to.ty)?;
        self.get(R2, pages)?;
        self.constant(R1, to.ty, self.pages);
        self.put(JMP | JEQ, [R2, 0], 1, 0);
        self.put(class | MOV, [R1, 0], 0, -1);
        self.set(to, R1)
    }
}

impl EbpfMachine {
    /// Writes one word: its opcode, its target and source registers, its
    /// offset and its immediate. A word past a transfer up to the next label
    /// lies on zero paths and stays out of the record.
    fn put(&mut self, code: u8, [to, from]: [u8; 2], off: i16, imm: i32) {
        if self.text.reached {
            let names = u64::from(to | (from << 4)) << 8;
            let off = u64::from(off.cast_unsigned()) << 16;
            let imm = u64::from(imm.cast_unsigned()) << 32;
            self.text.words.push(u64::from(code) | names | off | imm);
        }
    }

    /// Writes the 64-bit immediate `value` into `to`, the pseudo source
    /// `from` naming what the value names.
    fn wide(&mut self, to: u8, from: u8, value: u64) {
        self.put(LDDW, [to, from], 0, value.low_half().cast_signed());
        self.put(0, [0, 0], 0, value.high_half().cast_signed());
    }

    /// Writes `value` into `to` in the width of `ty`.
    fn constant(&mut self, to: u8, ty: Type, value: u64) {
        match (ty.bytes(), i32::try_from(value.cast_signed())) {
            (Bytes::Four, _) => {
                let imm = value.low_half().cast_signed();
                self.put(ALU | MOV, [to, 0], 0, imm);
            }
            (_, Ok(imm)) => self.put(ALU64 | MOV, [to, 0], 0, imm),
            (_, Err(_)) => self.wide(to, 0, value),
        }
    }

    /// Applies `op` of `class` to `to` and `value`: through the immediate
    /// where it holds the value, and through `r3` elsewhere.
    fn value(&mut self, class: u8, op: u8, to: u8, value: u64) {
        match i32::try_from(value.cast_signed()) {
            Ok(imm) => self.put(class | op, [to, 0], 0, imm),
            Err(_) => {
                self.wide(R3, 0, value);
                self.put(class | X | op, [to, R3], 0, 0);
            }
        }
    }

    /// Writes one into `r0` where the transfer `code` over `names` and `imm`
    /// holds, and zero elsewhere.
    fn flag(&mut self, code: u8, names: [u8; 2], imm: i32) {
        self.put(ALU | MOV, [R0, 0], 0, 1);
        self.put(code, names, 1, imm);
        self.put(ALU | MOV, [R0, 0], 0, 0);
    }

    /// Writes a transfer to `target`.
    fn jump(&mut self, code: u8, names: [u8; 2], imm: i32, target: Target) {
        if self.text.reached {
            self.text.waiting.push((self.text.words.len(), target));
        }
        self.put(code, names, 0, imm);
    }

    /// Loads the slot of `register` into `to`.
    fn get(&mut self, to: u8, register: Register) -> Result<()> {
        let off = self.slot(register)?;
        self.put(LDX | MEM | DW, [to, R10], off, 0);
        Ok(())
    }

    /// Stores `from` into the slot of `register`.
    fn set(&mut self, register: Register, from: u8) -> Result<()> {
        let off = self.slot(register)?;
        self.put(STX | MEM | DW, [R10, from], off, 0);
        Ok(())
    }

    /// Answers the frame offset of the slot of `register`, the next slot of
    /// the frame for a register the record names first.
    pub(crate) fn slot(&mut self, register: Register) -> Result<i16> {
        let text = &mut self.text;
        if let Some(&off) = text.slots.get(&register.index) {
            return Ok(off);
        }
        if text.taken == SLOTS {
            let record = text.record;
            bail!(
                InvalidInput,
                "record {record} passes the frame of 512 bytes"
            )
        }
        text.taken += 1;
        let off = -8 * i16::from(text.taken);
        text.slots.insert(register.index, off);
        Ok(off)
    }

    /// Writes the address of `access` in linear memory into `r1` and answers
    /// the offset its word names; an atomic access traps off its alignment.
    fn address(&mut self, access: Access) -> Result<i16> {
        let Access {
            address,
            offset,
            bytes,
            atomic,
        } = access;
        let bytes = bytes.count();
        if atomic && bytes < 4 {
            bail!(Unsupported, "atomics of {bytes} bytes lie outside eBPF")
        }
        self.get(R1, address)?;
        let near = i16::try_from(offset).ok().filter(|_| !atomic);
        if near.is_none() && offset != 0 {
            self.value(ALU64, ADD, R1, offset);
        }
        if atomic {
            let imm = i32::from(bytes - 1);
            self.jump(JMP | JSET, [R1, 0], imm, Target::Trap);
        }
        self.put(ALU64 | X | ADD, [R1, R6], 0, 0);
        Ok(near.unwrap_or(0))
    }

    /// Writes the address of `global` in map 1 into `r1`.
    fn global(&mut self, global: u32) -> Result<()> {
        let at = global.checked_mul(8);
        let Some(at) = at.filter(|_| global.to_usize() < self.globals) else {
            bail!(InvalidData, "global {global} lies past the globals")
        };
        self.wide(R1, PSEUDO_MAP, (u64::from(at) << 32) | 1);
        Ok(())
    }

    /// Writes `values` into the exchange area after the stop word, with `r1`
    /// holding the area.
    fn pass(&mut self, values: &[Register]) -> Result<()> {
        self.put(LDX | MEM | DW, [R1, R10], AREA, 0);
        for (off, &value) in self.exchange(values)?.zip(values) {
            self.get(R2, value)?;
            self.put(STX | MEM | DW, [R1, R2], off, 0);
        }
        Ok(())
    }

    /// Reads `values` from the exchange area after the stop word, which `r1`
    /// holds.
    fn receive(&mut self, values: &[Register]) -> Result<()> {
        for (off, &value) in self.exchange(values)?.zip(values) {
            self.put(LDX | MEM | DW, [R2, R1], off, 0);
            self.set(value, R2)?;
        }
        Ok(())
    }

    /// Answers the offsets of the words of the exchange area that hold
    /// `values`.
    fn exchange(
        &self,
        values: &[Register],
    ) -> Result<impl Iterator<Item = i16> + use<>> {
        if values.len() >= usize::from(self.area) {
            bail!(
                InvalidInput,
                "{} values pass the exchange area",
                values.len()
            )
        }
        Ok((1..).map(|word: i16| 8 * word))
    }

    /// Writes the count of the one bits of `r1` into `r1` through `r2` and
    /// `r3`: the sums of alternate bits, of pairs and of nibbles, then the
    /// product that sums the bytes into the top byte.
    fn count(&mut self, class: u8, bits: i32) {
        let [alternate, pairs, nibbles, ones] =
            COUNT.map(|mask| mask >> (64 - bits));
        // r1 -= (r1 >> 1) & alternate
        self.put(class | X | MOV, [R2, R1], 0, 0);
        self.put(class | RSH, [R2, 0], 0, 1);
        self.value(class, AND, R2, alternate);
        self.put(class | X | SUB, [R1, R2], 0, 0);
        // r1 = (r1 & pairs) + ((r1 >> 2) & pairs)
        self.put(class | X | MOV, [R2, R1], 0, 0);
        self.value(class, AND, R2, pairs);
        self.put(class | RSH, [R1, 0], 0, 2);
        self.value(class, AND, R1, pairs);
        self.put(class | X | ADD, [R1, R2], 0, 0);
        // r1 = (r1 + (r1 >> 4)) & nibbles
        self.put(class | X | MOV, [R2, R1], 0, 0);
        self.put(class | RSH, [R2, 0], 0, 4);
        self.put(class | X | ADD, [R1, R2], 0, 0);
        self.value(class, AND, R1, nibbles);
        // r1 = (r1 · ones) >> (bits - 8)
        self.value(class, MUL, R1, ones);
        self.put(class | RSH, [R1, 0], 0, bits - 8);
    }

    /// Writes the tails of the record, lands every transfer and turns the
    /// prologue to the head of the words. The prologue keeps the address of
    /// the exchange area in slot 0, the entry laying the area at the foot of
    /// its frame with the stop word zero, takes the parameters, writes the
    /// address of linear memory into `r6` and writes zero into every other
    /// slot.
    pub(crate) fn finish(&mut self) -> Result<()> {
        let used =
            |target| self.text.waiting.iter().any(|&(_, each)| each == target);
        let (traps, leaves) = (used(Target::Trap), used(Target::Leave));
        self.text.reached = true;
        let trap = traps.then_some(self.text.words.len());
        if traps {
            // the stop word holds one; r0 = 0
            self.put(LDX | MEM | DW, [R1, R10], AREA, 0);
            self.put(ST | MEM | DW, [R1, 0], 0, 1);
            self.put(ALU64 | MOV, [R0, 0], 0, 0);
        }
        let leave = (traps || leaves).then_some(self.text.words.len());
        if leave.is_some() {
            self.put(JMP | EXIT, [0, 0], 0, 0);
        }
        let Text {
            record,
            words,
            landings,
            waiting,
            ..
        } = &mut self.text;
        for &(at, target) in &*waiting {
            let to = match target {
                Target::Label(label) => landings.get(&label.0).copied(),
                Target::Trap => trap,
                Target::Leave => leave,
            };
            let Some(to) = to else {
                bail!(InvalidData, "{target:?} lies outside record {record}")
            };
            let span = to.to_i64() - at.to_i64() - 1;
            let Ok(span) = i16::try_from(span) else {
                bail!(InvalidInput, "record {record} jumps over {span} words")
            };
            words[at] |= u64::from(span.cast_unsigned()) << 16;
        }
        let body = self.text.words.len();
        let parameters = take(&mut self.text.parameters);
        let mut passed = parameters.as_slice();
        if self.text.entry {
            // r1 = the context, then the exchange area at the foot of the
            // frame, its stop word zero
            passed = parameters.get(..1).unwrap_or_default();
            if let Some(&context) = passed.first() {
                self.set(context, R1)?;
            }
            let foot = -8 * i32::from(self.area + 1);
            self.put(ALU64 | X | MOV, [R1, R10], 0, 0);
            self.put(ALU64 | ADD, [R1, 0], 0, foot);
            self.put(ST | MEM | DW, [R1, 0], 0, 0);
        }
        self.put(STX | MEM | DW, [R10, R1], AREA, 0);
        if !self.text.entry {
            self.receive(passed)?;
        }
        self.wide(R6, PSEUDO_MAP, 0);
        let kept: Vec<u32> = passed.iter().map(|each| each.index).collect();
        let slots = self.text.slots.iter();
        let zeros: Vec<i16> = slots
            .filter(|(index, _)| !kept.contains(index))
            .map(|(_, &off)| off)
            .collect();
        for off in zeros {
            self.put(ST | MEM | DW, [R10, 0], off, 0);
        }
        let head = self.text.words.len() - body;
        self.text.words.rotate_left(body);
        self.text.calls.iter_mut().for_each(|(at, _)| *at += head);
        Ok(())
    }
}

/// Answers the operation class, the transfer class and the bits of the
/// integer type `ty`.
fn class(ty: Type) -> Result<(u8, u8, i32)> {
    match ty {
        Type::I32 => Ok((ALU, JMP32, 32)),
        Type::I64 => Ok((ALU64, JMP, 64)),
        Type::F32 | Type::F64 => {
            bail!(Unsupported, "{ty:?} values lie outside this machine")
        }
    }
}

/// Answers the size field of an access of `bytes`.
const fn size(bytes: Bytes) -> u8 {
    match bytes {
        Bytes::One => B,
        Bytes::Two => H,
        Bytes::Four => W,
        Bytes::Eight => DW,
    }
}
