//! The x86-64 spelling of every PolyASM instruction on the host.
//!
//! Each virtual register holds the place the layout of its record gives it:
//! a general register, a register `xmm`, an eight-byte slot of the frame at
//! `rsp`, or zero places for a constant each use spells. A base instruction
//! reads its operands from their places, through `rax`, `rcx`, `rdx`, `xmm0`
//! and `xmm1` where its x86-64 form asks, and writes the answer into the
//! place of its target. A comparison whose answer the next branch alone reads
//! sets the flags that branch reads, a transfer to a landing that opens a
//! trap alone transfers to the trap of the record, and a jump to the landing
//! that follows writes zero code. Linear memory lies at `r15`, the state at
//! `r14`, and the globals in the bits the state holds. A bulk move of linear
//! memory calls its engine entry, the growth of linear memory and an import
//! call the engine entry with the record and the ticket of the instruction
//! over the passed words, and the record of an extension function the
//! machine accelerates calls the entry of its engine with the record. The
//! code reaches the second level of x86-64, whose SSE4.1 rounds floats and
//! whose POPCNT counts bits.

use ::alloc::{vec, vec::Vec};

use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Extension,
        Instruction, Label, Record, Register, Type, Unary, Value,
    },
    machine::Emitter,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    HostMachine,
    consts::{
        A, AE, B, BE, BYTES, COPY, E, ENTRIES, EXTEND, FILL, G, GE, GLOBALS, L,
        LE, NE, NP, P, R14, R15, RAX, RCX, RDI, RDX, RECORDS, REGISTERS, RSI,
        RSP, S, SERVE, WORDS, XMM0, XMM1,
    },
    engine,
    extension::{Engine, Function},
    layout::Place,
    text::{Operand, Target, field},
};

/// Writes every instruction as x86-64 code over the frame of the open record,
/// each bulk move of linear memory and each extension function the machine
/// accelerates through the engines of the machine.
impl Emitter for HostMachine {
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
        self.text.mark(label);
        Ok(())
    }

    fn emit_jump(&mut self, to: Label) -> Result<()> {
        let target = self.target(to);
        self.text.jump(None, target);
        Ok(())
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        let target = self.target(to);
        if let Place::Known(bits) = self.place(condition)? {
            if bits != 0 {
                self.text.jump(None, target);
            }
            return Ok(());
        }
        self.nonzero(condition)?;
        self.text.jump(Some(NE), target);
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
        self.get(RAX, index)?;
        // cmp rax, count; jae default
        let wide = self::wide(index.ty);
        self.text.op(&[], wide, &[0x81], 7, self::reg(RAX));
        self.text.imm32(count.cast_unsigned());
        let default = self.target(default);
        self.text.jump(Some(AE), default);
        // lea rcx, [rip + table]
        self.text.put(&[0x48, 0x8d, 0x0d]);
        let table = self.text.hole();
        // movsxd rax, [rcx + 4 · rax]; add rax, rcx; jmp rax
        let entry = self::memory(RCX, Some((RAX, 2)), 0);
        self.text.op(&[], true, &[0x63], RAX, entry);
        self.alu(0x01, true, RAX, RCX);
        self.text.op(&[], false, &[0xff], 4, self::reg(RAX));
        self.text.land(table);
        let targets: Vec<_> =
            targets.iter().map(|&each| self.target(each)).collect();
        self.text.table(&targets);
        Ok(())
    }

    fn emit_call(
        &mut self,
        record: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        if record.to_usize() >= self.state.table.len() {
            bail!(InvalidInput, "record {record} lies outside the program")
        }
        let Ok(at) = i32::try_from(u64::from(record) * 8) else {
            bail!(InvalidInput, "record {record} lies past the code table")
        };
        self.pass(arguments, 0)?;
        // mov rax, [r14 + entries]; call [rax + 8 · record]
        self.text.op(&[], true, &[0x8b], RAX, field(ENTRIES));
        let entry = self::memory(RAX, None, i64::from(at));
        self.text.op(&[], false, &[0xff], 2, entry);
        self.resume();
        self.take(results, 0)
    }

    fn emit_call_indirect(
        &mut self,
        callee: Register,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        self.pass(arguments, 0)?;
        self.get(RAX, callee)?;
        // cmp rax, [r14 + records]; jae trap
        self.text.op(&[], true, &[0x3b], RAX, field(RECORDS));
        self.text.jump(Some(AE), Target::Trap);
        // mov rcx, [r14 + entries]; call [rcx + 8 · rax]
        self.text.op(&[], true, &[0x8b], RCX, field(ENTRIES));
        let entry = self::memory(RCX, Some((RAX, 3)), 0);
        self.text.op(&[], false, &[0xff], 2, entry);
        self.resume();
        self.take(results, 0)
    }

    fn emit_host(
        &mut self,
        import: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let host = Instruction::Host {
            import,
            arguments: self::numbered(arguments, 0),
            results: self::numbered(results, arguments.len()),
        };
        self.serve(host, arguments, results)
    }

    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        self.pass(values, 0)?;
        // xor eax, eax; jmp exit
        self.text.put(&[0x31, 0xc0]);
        self.text.jump(None, Target::Exit);
        Ok(())
    }

    fn emit_trap(&mut self) -> Result<()> {
        self.text.jump(None, Target::Trap);
        Ok(())
    }

    fn emit_const(&mut self, to: Register, value: Value) -> Result<()> {
        let bits = engine::bits(value);
        match self.place(to)? {
            Place::Known(_) => {}
            Place::General(number) => self.text.constant(number, bits),
            Place::Vector(number) if bits == 0 => {
                self.sse(&[], 0x57, number, number);
            }
            Place::Slot(slot) if i32::try_from(bits).is_ok() => {
                // mov qword [slot], imm32
                self.text.op(&[], true, &[0xc7], 0, self::slot(slot));
                self.text.imm32(engine::low(bits));
            }
            Place::Vector(_) | Place::Slot(_) => {
                self.text.constant(RAX, bits);
                self.put(RAX, to)?;
            }
        }
        Ok(())
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        let (target, source) = (self.place(to)?, self.place(from)?);
        match (target, source) {
            _ if target == source => Ok(()),
            (_, Place::Known(bits)) => {
                let value = engine::value(to.ty, bits);
                self.emit_const(to, value)
            }
            (Place::General(number), _) => self.load(number, from),
            (Place::Vector(number), _) => self.fget(number, from),
            (_, Place::General(number)) => self.put(number, to),
            (_, Place::Vector(number)) => self.fput(number, to),
            _ => {
                self.load(RAX, from)?;
                self.put(RAX, to)
            }
        }
    }

    fn emit_select(
        &mut self,
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Result<()> {
        self.get(RDX, condition)?;
        self.load(RAX, then)?;
        self.load(RCX, otherwise)?;
        // the flags of rdx; cmovz rax, rcx
        self.alu(0x85, self::wide(condition.ty), RDX, RDX);
        self.text.op(&[], true, &[0x0f, 0x44], RAX, self::reg(RCX));
        self.put(RAX, to)
    }

    fn emit_unary(
        &mut self,
        op: Unary,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let ty = from.ty;
        if !engine::spells_unary(op, ty) {
            bail!(InvalidData, "{op:?} lies outside {ty:?}")
        }
        let wide = self::wide(ty);
        let bits = self::bits(ty);
        match op {
            Unary::Clz => {
                // bsr rax, rax; cmovz rax, rcx; sub rdx, rax over rcx = -1
                // and rdx = bits - 1
                self.get(RAX, from)?;
                self.text.constant(RCX, u64::MAX);
                self.text.op(&[], wide, &[0x0f, 0xbd], RAX, self::reg(RAX));
                self.text.op(&[], wide, &[0x0f, 0x44], RAX, self::reg(RCX));
                self.text.constant(RDX, bits - 1);
                self.alu(0x29, wide, RDX, RAX);
                return self.put(RDX, to);
            }
            Unary::Ctz => {
                // bsf rax, rax; cmovz rax, rcx over rcx = bits
                self.get(RAX, from)?;
                self.text.constant(RCX, bits);
                self.text.op(&[], wide, &[0x0f, 0xbc], RAX, self::reg(RAX));
                self.text.op(&[], wide, &[0x0f, 0x44], RAX, self::reg(RCX));
            }
            Unary::Popcnt => {
                self.get(RAX, from)?;
                let popcnt = [0x0f, 0xb8];
                self.text.op(&[0xf3], wide, &popcnt, RAX, self::reg(RAX));
            }
            Unary::Eqz => {
                self.get(RAX, from)?;
                self.alu(0x85, wide, RAX, RAX);
                self.flag(E);
            }
            Unary::Extend8S | Unary::Extend16S => {
                // movsx rax, al or ax
                self.get(RAX, from)?;
                let code = if op == Unary::Extend8S { 0xbe } else { 0xbf };
                self.text.op(&[], wide, &[0x0f, code], RAX, self::reg(RAX));
            }
            Unary::Extend32S => {
                let at = self.integer(from, RAX)?;
                self.text.op(&[], true, &[0x63], RAX, at);
            }
            Unary::Abs | Unary::Neg => {
                // and rax, rcx or xor rax, rcx over the mask of the sign
                let sign = 1 << (bits - 1);
                let abs = op == Unary::Abs;
                self.get(RAX, from)?;
                self.text.constant(RCX, if abs { sign - 1 } else { sign });
                self.alu(if abs { 0x21 } else { 0x31 }, wide, RAX, RCX);
            }
            Unary::Sqrt => {
                let at = self.float_operand(from, XMM0)?;
                let target = self.vector(to)?;
                let scalar = self::scalar(ty);
                self.text.op(scalar, false, &[0x0f, 0x51], target, at);
                return self.fput(target, to);
            }
            Unary::Ceil | Unary::Floor | Unary::Trunc | Unary::Nearest => {
                // roundss or roundsd with the mode and the precision mask
                let mode = match op {
                    Unary::Nearest => 0x8,
                    Unary::Floor => 0x9,
                    Unary::Ceil => 0xa,
                    _ => 0xb,
                };
                let at = self.float_operand(from, XMM0)?;
                let target = self.vector(to)?;
                let round = [0x0f, 0x3a, if wide { 0x0b } else { 0x0a }];
                self.text.op(&[0x66], false, &round, target, at);
                self.text.put(&[mode]);
                return self.fput(target, to);
            }
        }
        self.put(RAX, to)
    }

    fn emit_binary(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        if !engine::spells_binary(op, ty) {
            bail!(InvalidData, "{op:?} lies outside {ty:?}")
        }
        if ty.float() {
            return self.float(op, to, a, b);
        }
        let wide = self::wide(ty);
        if op == Binary::Shl && self.text.layout.size(a) {
            // mov target, [r14 + bytes]
            let into = self.general(to)?;
            self.text.op(&[], true, &[0x8b], into, field(BYTES));
            return self.put(into, to);
        }
        if matches!(
            op,
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU
        ) {
            self.get(RAX, a)?;
            self.get(RCX, b)?;
            return self.divide(op, wide, to);
        }
        // An operation whose order the answer keeps reads its operands the
        // other way round where its target holds `b`.
        let swapped = matches!(
            op,
            Binary::Add | Binary::Mul | Binary::And | Binary::Or | Binary::Xor
        ) && self.place(to)? == self.place(b)?;
        let (a, b) = if swapped { (b, a) } else { (a, b) };
        let target = match self.place(to)? {
            Place::General(number)
                if self.place(b)? != Place::General(number) =>
            {
                number
            }
            _ => RAX,
        };
        let known = self.immediate(b, wide)?;
        match op {
            Binary::Shl
            | Binary::ShrS
            | Binary::ShrU
            | Binary::Rotl
            | Binary::Rotr => {
                // shl, sar, shr, rol or ror of the target by imm8 or by cl
                let code = match op {
                    Binary::Shl => 4,
                    Binary::ShrS => 7,
                    Binary::ShrU => 5,
                    Binary::Rotl => 0,
                    _ => 1,
                };
                match known {
                    Some(bits) => {
                        self.get(target, a)?;
                        let count = bits & (self::bits(ty) - 1);
                        let rm = self::reg(target);
                        self.text.op(&[], wide, &[0xc1], code, rm);
                        self.text.put(&count.to_le_bytes()[..1]);
                    }
                    None => {
                        self.get(RCX, b)?;
                        self.get(target, a)?;
                        let rm = self::reg(target);
                        self.text.op(&[], wide, &[0xd3], code, rm);
                    }
                }
            }
            Binary::Mul => {
                self.get(target, a)?;
                if let Some(bits) = known {
                    // imul target, target, imm32
                    let rm = self::reg(target);
                    self.text.op(&[], wide, &[0x69], target, rm);
                    self.text.imm32(engine::low(bits));
                } else {
                    let rm = self.integer(b, RCX)?;
                    self.text.op(&[], wide, &[0x0f, 0xaf], target, rm);
                }
            }
            _ => {
                // op target, imm32 or op target, r/m
                let (extension, code) = match op {
                    Binary::Add => (0, 0x03),
                    Binary::Sub => (5, 0x2b),
                    Binary::And => (4, 0x23),
                    Binary::Or => (1, 0x0b),
                    _ => (6, 0x33),
                };
                self.get(target, a)?;
                if let Some(bits) = known {
                    let rm = self::reg(target);
                    self.text.op(&[], wide, &[0x81], extension, rm);
                    self.text.imm32(engine::low(bits));
                } else {
                    let rm = self.integer(b, RCX)?;
                    self.text.op(&[], wide, &[code], target, rm);
                }
            }
        }
        self.put(target, to)
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        let (code, swap) = self::condition(op, ty)?;
        self.flags(ty, a, b, swap)?;
        if !ty.float() {
            self.flag(code);
            return self.put(RAX, to);
        }
        // setcc al, then for equality setnp cl; and al, cl or setp cl; or
        // al, cl; movzx eax, al
        self.set(code, RAX);
        let ordered = match op {
            Compare::Eq => Some((NP, 0x20)),
            Compare::Ne => Some((P, 0x08)),
            _ => None,
        };
        if let Some((parity, join)) = ordered {
            self.set(parity, RCX);
            self.text.op(&[], false, &[join], RCX, self::reg(RAX));
        }
        self.text.op(&[], false, &[0x0f, 0xb6], RAX, self::reg(RAX));
        self.put(RAX, to)
    }

    fn emit_convert(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let (source, target) = (from.ty, to.ty);
        let same = self::wide(source) == self::wide(target);
        let wrap = op == Convert::Wrap;
        match (op, source.float(), target.float()) {
            (Convert::Wrap | Convert::ExtendU, false, false)
                if !same && wrap == self::wide(source) =>
            {
                // mov target32, r/m32
                let at = self.integer(from, RAX)?;
                let into = self.general(to)?;
                self.text.op(&[], false, &[0x8b], into, at);
                return self.put(into, to);
            }
            (Convert::ExtendS, false, false)
                if !same && source == Type::I32 =>
            {
                // movsxd target, r/m32
                let at = self.integer(from, RAX)?;
                let into = self.general(to)?;
                self.text.op(&[], true, &[0x63], into, at);
                return self.put(into, to);
            }
            (Convert::Reinterpret, float, _)
                if same && float != target.float() =>
            {
                self.get(RAX, from)?;
            }
            (Convert::FloatS, false, true) => {
                let at = self.integer(from, RAX)?;
                let into = self.vector(to)?;
                let scalar = self::scalar(target);
                let wide = self::wide(source);
                self.text.op(scalar, wide, &[0x0f, 0x2a], into, at);
                return self.fput(into, to);
            }
            (Convert::FloatU, false, true) => return self.unsigned(to, from),
            (Convert::Demote, true, true) if source == Type::F64 && !same => {
                let at = self.float_operand(from, XMM0)?;
                let into = self.vector(to)?;
                self.text.op(&[0xf2], false, &[0x0f, 0x5a], into, at);
                return self.fput(into, to);
            }
            (Convert::Promote, true, true) if source == Type::F32 && !same => {
                let at = self.float_operand(from, XMM0)?;
                let into = self.vector(to)?;
                self.text.op(&[0xf3], false, &[0x0f, 0x5a], into, at);
                return self.fput(into, to);
            }
            (
                Convert::TruncS
                | Convert::TruncU
                | Convert::TruncSatS
                | Convert::TruncSatU,
                true,
                false,
            ) => return self.truncate(op, to, from),
            _ => bail!(InvalidData, "{op:?} lies outside {source:?}"),
        }
        self.put(RAX, to)
    }

    fn emit_load(
        &mut self,
        to: Register,
        access: Access,
        signed: bool,
    ) -> Result<()> {
        let at = self.address(access)?;
        if let Place::Vector(number) = self.place(to)?
            && to.ty.bytes() == access.bytes
        {
            // movss or movsd xmm, [m]
            let scalar = self::scalar(to.ty);
            self.text.op(scalar, false, &[0x0f, 0x10], number, at);
            return Ok(());
        }
        let wide = self::wide(to.ty);
        let (wide, opcode): (bool, &[u8]) = match (access.bytes, signed) {
            (Bytes::One, false) => (false, &[0x0f, 0xb6]),
            (Bytes::One, true) => (wide, &[0x0f, 0xbe]),
            (Bytes::Two, false) => (false, &[0x0f, 0xb7]),
            (Bytes::Two, true) => (wide, &[0x0f, 0xbf]),
            (Bytes::Four, true) if wide => (true, &[0x63]),
            (Bytes::Four, _) => (false, &[0x8b]),
            (Bytes::Eight, _) => (true, &[0x8b]),
        };
        let into = self.general(to)?;
        self.text.op(&[], wide, opcode, into, at);
        self.put(into, to)
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        let at = self.address(access)?;
        let bytes = access.bytes;
        let place = self.place(from)?;
        match place {
            Place::Vector(number)
                if !access.atomic && from.ty.bytes() == bytes =>
            {
                // movss or movsd [m], xmm
                let scalar = self::scalar(from.ty);
                self.text.op(scalar, false, &[0x0f, 0x11], number, at);
                return Ok(());
            }
            // A byte of `rbp` or `rdi` takes a REX prefix the store spells
            // through `rcx` alone.
            Place::General(number)
                if !access.atomic
                    && (bytes != Bytes::One || !(4..8).contains(&number)) =>
            {
                let (prefixes, wide, code) =
                    self::sized(bytes, [0x88, 0x89], false);
                self.text.op(prefixes, wide, &[code], number, at);
                return Ok(());
            }
            _ => {}
        }
        self.load(RCX, from)?;
        // xchg for the sequential consistency of an atomic store, mov
        // elsewhere
        let codes = if access.atomic {
            [0x86, 0x87]
        } else {
            [0x88, 0x89]
        };
        let (prefixes, wide, code) = self::sized(bytes, codes, false);
        self.text.op(prefixes, wide, &[code], RCX, at);
        Ok(())
    }

    fn emit_atomic(
        &mut self,
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    ) -> Result<()> {
        let at = self.address(access)?;
        let bytes = access.bytes;
        self.load(RCX, value)?;
        match op {
            Atomic::Add | Atomic::Sub => {
                // neg rcx for `Sub`; lock xadd [m], rcx
                if op == Atomic::Sub {
                    self.text.op(&[], true, &[0xf7], 3, self::reg(RCX));
                }
                let (prefixes, wide, code) =
                    self::sized(bytes, [0xc0, 0xc1], true);
                self.text.op(prefixes, wide, &[0x0f, code], RCX, at);
            }
            Atomic::Swap => {
                let (prefixes, wide, code) =
                    self::sized(bytes, [0x86, 0x87], false);
                self.text.op(prefixes, wide, &[code], RCX, at);
            }
            Atomic::And | Atomic::Or | Atomic::Xor => {
                // mov rax, [m]; top: mov rdx, rax; op rdx, rcx;
                // lock cmpxchg [m], rdx; jne top; mov rcx, rax
                self.widen(RAX, bytes, at);
                let top = self.text.bytes.len();
                self.text.op(&[], true, &[0x89], RAX, self::reg(RDX));
                let code = match op {
                    Atomic::And => 0x21,
                    Atomic::Or => 0x09,
                    _ => 0x31,
                };
                self.alu(code, true, RDX, RCX);
                let (prefixes, wide, code) =
                    self::sized(bytes, [0xb0, 0xb1], true);
                self.text.op(prefixes, wide, &[0x0f, code], RDX, at);
                self.text.back(Some(NE), top);
                self.text.op(&[], true, &[0x89], RAX, self::reg(RCX));
            }
        }
        self.zero(RCX, bytes);
        self.put(RCX, to)
    }

    fn emit_exchange(
        &mut self,
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    ) -> Result<()> {
        let at = self.address(access)?;
        self.load(RAX, expected)?;
        self.load(RCX, replacement)?;
        // lock cmpxchg [m], rcx
        let (prefixes, wide, code) =
            self::sized(access.bytes, [0xb0, 0xb1], true);
        self.text.op(prefixes, wide, &[0x0f, code], RCX, at);
        self.zero(RAX, access.bytes);
        self.put(RAX, to)
    }

    fn emit_fence(&mut self) -> Result<()> {
        // mfence
        self.text.put(&[0x0f, 0xae, 0xf0]);
        Ok(())
    }

    fn emit_global_get(&mut self, to: Register, global: u32) -> Result<()> {
        // mov rax, [r14 + globals]; mov target, [rax + 8 · global]
        let at = self.global(global)?;
        self.text.op(&[], true, &[0x8b], RAX, field(GLOBALS));
        if let Place::Vector(number) = self.place(to)? {
            let scalar = self::scalar(Type::F64);
            self.text.op(scalar, false, &[0x0f, 0x10], number, at);
            return Ok(());
        }
        let into = self.general(to)?;
        self.text.op(&[], true, &[0x8b], into, at);
        self.put(into, to)
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        // mov rax, [r14 + globals]; mov [rax + 8 · global], source
        let at = self.global(global)?;
        self.text.op(&[], true, &[0x8b], RAX, field(GLOBALS));
        let source = match self.place(from)? {
            Place::General(number) => number,
            _ => {
                self.load(RCX, from)?;
                RCX
            }
        };
        self.text.op(&[], true, &[0x89], source, at);
        Ok(())
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        // mov target, [r14 + bytes]; shr target, the bits of one page
        let into = self.general(to)?;
        self.text.op(&[], true, &[0x8b], into, field(BYTES));
        self.text.op(&[], true, &[0xc1], 5, self::reg(into));
        self.text.put(&PAGE.trailing_zeros().to_le_bytes()[..1]);
        self.put(into, to)
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        let [pages_word, to_word] =
            [(pages, 0), (to, 1)].map(|(each, k)| Register {
                index: k,
                ty: each.ty,
            });
        let grow = Instruction::MemoryGrow {
            to: to_word,
            pages: pages_word,
        };
        self.serve(grow, &[pages], &[to])
    }

    fn emit_memory_copy(
        &mut self,
        to: Register,
        from: Register,
        length: Register,
    ) -> Result<()> {
        self.bulk(COPY, [to, from, length])
    }

    fn emit_memory_fill(
        &mut self,
        to: Register,
        value: Register,
        length: Register,
    ) -> Result<()> {
        self.bulk(FILL, [to, value, length])
    }

    fn emit_extension(
        &mut self,
        extension: &Extension,
        record: &Record,
    ) -> Result<()> {
        let Some(function) = Function::of(extension) else {
            let Extension { namespace, name } = extension;
            bail!(Unsupported, "{namespace}.{name} lies outside this machine")
        };
        if !function.fits(record) {
            return self.body(&record.body);
        }
        let Some(ordinal) = self.open else {
            bail!(InvalidInput, "an extension arrives outside a record")
        };
        let results: Vec<_> = (0..)
            .zip(&record.results)
            .map(|(index, &ty)| Register { index, ty })
            .collect();
        self.text.engine = Some(Engine {
            function,
            parameters: self::numbered(&record.parameters, 0),
            results,
        });
        self.words(record.results.len())?;
        self.pass(&record.parameters, 0)?;
        // mov rdi, r14; mov rsi, [r14 + words]; mov edx, record;
        // call [r14 + extend]; the answers stand in the passed words
        self.text.op(&[], true, &[0x89], R14, self::reg(RDI));
        self.text.op(&[], true, &[0x8b], RSI, field(WORDS));
        self.text.constant(RDX, ordinal.to_u64());
        self.text.op(&[], false, &[0xff], 2, field(EXTEND));
        self.resume();
        // xor eax, eax; jmp exit
        self.text.put(&[0x31, 0xc0]);
        self.text.jump(None, Target::Exit);
        Ok(())
    }
}

impl HostMachine {
    /// Writes the instructions of `body`. A comparison or an `Eqz` whose
    /// register the next branch alone reads sets the flags that branch reads,
    /// a branch to the landing right after the jump that follows it
    /// transfers to the landing of that jump where its condition fails, and
    /// a jump to the landing that follows, past landings that open a trap
    /// alone, writes zero code and skips those landings.
    pub(crate) fn body(&mut self, body: &[Instruction]) -> Result<()> {
        let mut at = 0;
        while let Some(instruction) = body.get(at) {
            let branch = match body.get(at + 1) {
                Some(&Instruction::Branch { condition, to }) => {
                    Some((condition, to))
                }
                _ => None,
            };
            if let (Some((address, bytes, n)), Some((_, label))) =
                (self.text.layout.bound(at), branch)
            {
                // lea rax, [address + n]; cmp rax, bytes; ja target
                match self.place(address)? {
                    Place::General(number) => {
                        let at = self::memory(number, None, n.to_i64());
                        self.text.op(&[], true, &[0x8d], RAX, at);
                    }
                    _ => {
                        self.get(RAX, address)?;
                        self.text.op(&[], true, &[0x81], 0, self::reg(RAX));
                        self.text.imm32(engine::low(n));
                    }
                }
                let rm = self.integer(bytes, RCX)?;
                self.text.op(&[], true, &[0x3b], RAX, rm);
                let target = self.target(label);
                self.text.jump(Some(A), target);
                at += 2;
                continue;
            }
            if let (Some((first, second)), Some((_, label))) =
                (self.text.layout.joined(at), branch)
            {
                for each in [first, second] {
                    if let Instruction::Compare { op, a, b, .. } = body[each] {
                        self.fuse(op, [a, b], label, None)?;
                    }
                }
                at += 2;
                continue;
            }
            match (instruction, branch) {
                (
                    &(Instruction::Compare { to, .. }
                    | Instruction::Binary { to, .. }),
                    _,
                ) if self.text.layout.deferred(to) => {
                    at += 1;
                    continue;
                }
                (&Instruction::MemorySize { to }, _)
                    if self.text.layout.size(to) =>
                {
                    at += 1;
                    continue;
                }
                (
                    &Instruction::Compare { op, to, a, b },
                    Some((read, label)),
                ) if read == to && self.text.layout.once(to) => {
                    let past = self::past(body, at + 2, label);
                    let inverted = self.fuse(op, [a, b], label, past)?;
                    at += if inverted { 3 } else { 2 };
                    continue;
                }
                (
                    &Instruction::Unary {
                        op: Unary::Eqz,
                        to,
                        from,
                    },
                    Some((read, label)),
                ) if read == to && self.text.layout.once(to) => {
                    self.nonzero(from)?;
                    if let Some(past) = self::past(body, at + 2, label) {
                        let target = self.target(past);
                        self.text.jump(Some(NE), target);
                        at += 3;
                    } else {
                        let target = self.target(label);
                        self.text.jump(Some(E), target);
                        at += 2;
                    }
                    continue;
                }
                (&Instruction::Branch { condition, to }, _)
                    if !matches!(self.place(condition)?, Place::Known(_)) =>
                {
                    if let Some(past) = self::past(body, at + 1, to) {
                        self.nonzero(condition)?;
                        let target = self.target(past);
                        self.text.jump(Some(E), target);
                        at += 2;
                        continue;
                    }
                }
                (&Instruction::Jump(label), _) => {
                    let mut next = at + 1;
                    while let (
                        Some(&Instruction::Label(skipped)),
                        Some(Instruction::Trap),
                    ) = (body.get(next), body.get(next + 1))
                        && skipped != label
                        && self.text.layout.trap(skipped)
                    {
                        next += 2;
                    }
                    if body.get(next) == Some(&Instruction::Label(label)) {
                        at = next;
                        continue;
                    }
                }
                _ => {}
            }
            self.emit(instruction)?;
            at += 1;
        }
        Ok(())
    }

    /// Writes the comparison `op` of `a` and `b` and the transfer to `label`
    /// where it holds, or the transfer to `past` where it fails, the landing
    /// of the jump `label` lands right after; answers `true` for the transfer
    /// to `past`.
    fn fuse(
        &mut self,
        op: Compare,
        [a, b]: [Register; 2],
        label: Label,
        past: Option<Label>,
    ) -> Result<bool> {
        let ty = a.ty;
        let (code, swap) = self::condition(op, ty)?;
        self.flags(ty, a, b, swap)?;
        match (op, ty.float(), past) {
            (Compare::Eq, true, _) => {
                // jp over; je target
                let target = self.target(label);
                let over = self.text.ahead(Some(P));
                self.text.jump(Some(E), target);
                self.text.land(over);
            }
            (Compare::Ne, true, _) => {
                // jne target; jp target
                let target = self.target(label);
                self.text.jump(Some(NE), target);
                self.text.jump(Some(P), target);
            }
            // The condition code of the failure inverts the low bit, and the
            // unordered pair fails `above` and `above or equal` alike.
            (_, _, Some(past)) => {
                let target = self.target(past);
                self.text.jump(Some(code ^ 1), target);
                return Ok(true);
            }
            _ => {
                let target = self.target(label);
                self.text.jump(Some(code), target);
            }
        }
        Ok(false)
    }

    /// Writes the flags of `a` against `b`: `cmp` over integers, `ucomiss`
    /// or `ucomisd` over floats, `b` against `a` where `swap` holds.
    fn flags(
        &mut self,
        ty: Type,
        a: Register,
        b: Register,
        swap: bool,
    ) -> Result<()> {
        let wide = self::wide(ty);
        if !ty.float() {
            let left = match self.place(a)? {
                Place::General(number) => number,
                _ => {
                    self.get(RAX, a)?;
                    RAX
                }
            };
            if let Some(bits) = self.immediate(b, wide)? {
                // cmp left, imm32
                self.text.op(&[], wide, &[0x81], 7, self::reg(left));
                self.text.imm32(engine::low(bits));
            } else {
                // cmp left, r/m
                let rm = self.integer(b, RCX)?;
                self.text.op(&[], wide, &[0x3b], left, rm);
            }
            return Ok(());
        }
        let (a, b) = if swap { (b, a) } else { (a, b) };
        let left = match self.place(a)? {
            Place::Vector(number) => number,
            _ => {
                self.fget(XMM0, a)?;
                XMM0
            }
        };
        let rm = self.float_operand(b, XMM1)?;
        let prefixes: &[u8] = if ty == Type::F64 { &[0x66] } else { &[] };
        self.text.op(prefixes, false, &[0x0f, 0x2e], left, rm);
        Ok(())
    }

    /// Writes the flags of `register` against zero.
    fn nonzero(&mut self, register: Register) -> Result<()> {
        let wide = self::wide(register.ty);
        match self.place(register)? {
            Place::General(number) => {
                self.alu(0x85, wide, number, number);
            }
            Place::Slot(slot) => {
                // cmp [slot], 0
                self.text.op(&[], wide, &[0x83], 7, self::slot(slot));
                self.text.put(&[0]);
            }
            _ => {
                self.get(RAX, register)?;
                self.alu(0x85, wide, RAX, RAX);
            }
        }
        Ok(())
    }

    /// Answers the landing a transfer to `label` reaches: the trap of the
    /// record where the landing of `label` opens a trap alone.
    fn target(&mut self, label: Label) -> Target {
        self.text.name(label);
        if self.text.layout.trap(label) {
            Target::Trap
        } else {
            Target::Label(label)
        }
    }

    /// Writes the words a call passes or a return answers from `registers`,
    /// from the word `first` on.
    fn pass(&mut self, registers: &[Register], first: usize) -> Result<()> {
        self.words(first + registers.len())?;
        // mov rdx, [r14 + words]; mov [rdx + 8 · k], source
        self.text.op(&[], true, &[0x8b], RDX, field(WORDS));
        for (k, &register) in (first..).zip(registers) {
            let word = self::word(k.to_i64() * 8);
            match self.place(register)? {
                Place::General(number) => {
                    self.text.op(&[], true, &[0x89], number, word);
                }
                Place::Vector(number) => {
                    let scalar = self::scalar(Type::F64);
                    self.text.op(scalar, false, &[0x0f, 0x11], number, word);
                }
                _ => {
                    self.load(RAX, register)?;
                    self.text.op(&[], true, &[0x89], RAX, word);
                }
            }
        }
        Ok(())
    }

    /// Reads the words a call passes or a return answers into `registers`,
    /// from the word `first` on.
    pub(crate) fn take(
        &mut self,
        registers: &[Register],
        first: usize,
    ) -> Result<()> {
        self.words(first + registers.len())?;
        // mov rdx, [r14 + words]; mov target, [rdx + 8 · k]
        self.text.op(&[], true, &[0x8b], RDX, field(WORDS));
        for (k, &register) in (first..).zip(registers) {
            let word = self::word(k.to_i64() * 8);
            match self.place(register)? {
                Place::Known(_) => {}
                Place::General(number) => {
                    self.text.op(&[], true, &[0x8b], number, word);
                }
                Place::Vector(number) => {
                    let scalar = self::scalar(Type::F64);
                    self.text.op(scalar, false, &[0x0f, 0x10], number, word);
                }
                Place::Slot(_) => {
                    self.text.op(&[], true, &[0x8b], RAX, word);
                    self.put(RAX, register)?;
                }
            }
        }
        Ok(())
    }

    /// Spans `count` passed words.
    fn words(&mut self, count: usize) -> Result<()> {
        if count > REGISTERS.to_usize() {
            bail!(InvalidInput, "one call passes {count} values")
        }
        let passed = &mut self.state.passed;
        if passed.len() < count {
            passed.resize(count, 0);
            self.state.refresh();
        }
        Ok(())
    }

    /// Writes the return from a call: the exit of a status other than zero.
    /// Linear memory keeps its address for the whole life of the machine, so
    /// `r15` holds it across every call.
    fn resume(&mut self) {
        // the flags of eax; jnz exit
        self.alu(0x85, false, RAX, RAX);
        self.text.jump(Some(NE), Target::Exit);
    }

    /// Writes the call of the engine entry over `instruction`, whose
    /// registers name the passed words: `inputs` pass from the first word on
    /// and `outputs` land from the word past them on.
    fn serve(
        &mut self,
        instruction: Instruction,
        inputs: &[Register],
        outputs: &[Register],
    ) -> Result<()> {
        let record = self.open.and_then(|k| u32::try_from(k).ok());
        let Some(record) = record else {
            bail!(InvalidInput, "an instruction arrives outside a record")
        };
        let Ok(ticket) = u32::try_from(self.text.services.len()) else {
            bail!(InvalidInput, "record {record} serves past u32::MAX tickets")
        };
        self.text.services.push(instruction);
        self.words(inputs.len() + outputs.len())?;
        self.pass(inputs, 0)?;
        // mov rdi, r14; mov rsi, [r14 + words]; mov edx, record;
        // mov ecx, ticket; call [r14 + serve]
        self.text.op(&[], true, &[0x89], R14, self::reg(RDI));
        self.text.op(&[], true, &[0x8b], RSI, field(WORDS));
        self.text.constant(RDX, u64::from(record));
        self.text.constant(RCX, u64::from(ticket));
        self.text.op(&[], false, &[0xff], 2, field(SERVE));
        self.resume();
        self.take(outputs, inputs.len())
    }

    /// Writes the call of the engine entry at `entry` of a bulk move of
    /// linear memory over its target, its value or source, and its length.
    fn bulk(&mut self, entry: usize, operands: [Register; 3]) -> Result<()> {
        // mov rsi, to; mov rdx, value or from; mov rcx, length; mov rdi, r14;
        // call [r14 + entry]
        for (number, register) in [RSI, RDX, RCX].into_iter().zip(operands) {
            self.get(number, register)?;
        }
        self.text.op(&[], true, &[0x89], R14, self::reg(RDI));
        self.text.op(&[], false, &[0xff], 2, field(entry));
        self.resume();
        Ok(())
    }

    /// Answers the operand of the bits of `global`, at `rax` plus eight bytes
    /// for each global ahead of it.
    fn global(&mut self, global: u32) -> Result<Operand> {
        if global.to_usize() >= self.state.globals.len() {
            bail!(InvalidData, "global {global} lies past the end")
        }
        let Ok(at) = i32::try_from(u64::from(global) * 8) else {
            bail!(InvalidData, "global {global} lies past the end")
        };
        Ok(self::memory(RAX, None, i64::from(at)))
    }

    /// Answers the operand of linear memory `access` reaches: at the address
    /// register itself where a general register holds it, at the constant
    /// address where it fits a displacement, and through `rsi` elsewhere. An
    /// atomic access traps off the alignment of its bytes.
    fn address(&mut self, access: Access) -> Result<Operand> {
        let near = i32::try_from(access.offset).ok();
        if let Some(near) = near.filter(|_| !access.atomic) {
            let near = i64::from(near);
            match self.place(access.address)? {
                Place::General(number) => {
                    return Ok(self::memory(R15, Some((number, 0)), near));
                }
                Place::Known(bits) => {
                    let at = bits.checked_add(access.offset);
                    if let Some(at) = at.and_then(|at| i32::try_from(at).ok()) {
                        return Ok(self::memory(R15, None, i64::from(at)));
                    }
                }
                Place::Vector(_) | Place::Slot(_) => {}
            }
            self.get(RSI, access.address)?;
            return Ok(self::memory(R15, Some((RSI, 0)), near));
        }
        self.get(RSI, access.address)?;
        if access.offset != 0 {
            // mov rcx, offset; add rsi, rcx
            self.text.constant(RCX, access.offset);
            self.alu(0x01, true, RSI, RCX);
        }
        let mask = u32::from(access.bytes.count()) - 1;
        if access.atomic && mask != 0 {
            // the flags of esi and mask; jnz trap
            self.text.op(&[], false, &[0xf7], 0, self::reg(RSI));
            self.text.imm32(mask);
            self.text.jump(Some(NE), Target::Trap);
        }
        Ok(self::memory(R15, Some((RSI, 0)), 0))
    }

    /// Answers the place of `register` in the layout of the open record.
    fn place(&mut self, register: Register) -> Result<Place> {
        let index = register.index;
        if index >= REGISTERS {
            bail!(InvalidInput, "register {index} lies past the frame")
        }
        self.text.raise(register);
        Ok(self.text.layout.place(register))
    }

    /// Answers the constant `register` holds where an immediate of 32 bits
    /// spells it, sign-extended in 64 bits where `wide` holds.
    fn immediate(
        &mut self,
        register: Register,
        wide: bool,
    ) -> Result<Option<u64>> {
        Ok(match self.place(register)? {
            Place::Known(bits)
                if !wide || i32::try_from(bits.cast_signed()).is_ok() =>
            {
                Some(bits)
            }
            _ => None,
        })
    }

    /// Answers the general register an answer for `register` lands in: the
    /// general register of its place, or `rax`.
    fn general(&mut self, register: Register) -> Result<u8> {
        Ok(match self.place(register)? {
            Place::General(number) => number,
            _ => RAX,
        })
    }

    /// Answers the register `xmm` an answer for `register` lands in: the
    /// register of its place, or `xmm0`.
    fn vector(&mut self, register: Register) -> Result<u8> {
        Ok(match self.place(register)? {
            Place::Vector(number) => number,
            _ => XMM0,
        })
    }

    /// Answers the integer operand of `register`: its general register or
    /// its slot, or the general register `scratch` its bits land in.
    fn integer(&mut self, register: Register, scratch: u8) -> Result<Operand> {
        match self.place(register)? {
            Place::General(number) => Ok(self::reg(number)),
            Place::Slot(slot) => Ok(self::slot(slot)),
            Place::Known(_) | Place::Vector(_) => {
                self.get(scratch, register)?;
                Ok(self::reg(scratch))
            }
        }
    }

    /// Answers the float operand of `register`: its register `xmm` or its
    /// slot, or the register `xmm` of the number `scratch` its bits land in.
    fn float_operand(
        &mut self,
        register: Register,
        scratch: u8,
    ) -> Result<Operand> {
        match self.place(register)? {
            Place::Vector(number) => Ok(self::reg(number)),
            Place::Slot(slot) => Ok(self::slot(slot)),
            Place::Known(_) | Place::General(_) => {
                self.fget(scratch, register)?;
                Ok(self::reg(scratch))
            }
        }
    }

    /// Loads the bits of `register` at the width of its type into the
    /// general register `to`.
    fn get(&mut self, to: u8, register: Register) -> Result<()> {
        let wide = self::wide(register.ty);
        self.read(to, register, wide)
    }

    /// Loads the whole bits of `register` into the general register `to`.
    fn load(&mut self, to: u8, register: Register) -> Result<()> {
        self.read(to, register, true)
    }

    /// Loads the bits of `register`, all 64 where `wide` holds and the low 32
    /// elsewhere, into the general register `to`.
    fn read(&mut self, to: u8, register: Register, wide: bool) -> Result<()> {
        match self.place(register)? {
            Place::Known(bits) => self.text.constant(to, bits),
            Place::General(number) if number == to => {}
            Place::General(number) => self.alu(0x89, wide, to, number),
            Place::Vector(number) => {
                // movq or movd to, xmm
                let rm = self::reg(to);
                self.text.op(&[0x66], wide, &[0x0f, 0x7e], number, rm);
            }
            Place::Slot(slot) => {
                self.text.op(&[], wide, &[0x8b], to, self::slot(slot));
            }
        }
        Ok(())
    }

    /// Stores the general register `from` into the place of `register`.
    fn put(&mut self, from: u8, register: Register) -> Result<()> {
        match self.place(register)? {
            Place::Known(_) => {}
            Place::General(number) if number == from => {}
            Place::General(number) => self.alu(0x89, true, number, from),
            Place::Vector(number) => {
                // movq xmm, from
                let rm = self::reg(from);
                self.text.op(&[0x66], true, &[0x0f, 0x6e], number, rm);
            }
            Place::Slot(slot) => {
                self.text.op(&[], true, &[0x89], from, self::slot(slot));
            }
        }
        Ok(())
    }

    /// Loads the float `register` holds into the register `xmm` of the
    /// number `to`.
    fn fget(&mut self, to: u8, register: Register) -> Result<()> {
        match self.place(register)? {
            Place::Known(0) => self.sse(&[], 0x57, to, to),
            Place::Known(bits) => {
                // mov rcx, bits; movq xmm, rcx
                self.text.constant(RCX, bits);
                let rm = self::reg(RCX);
                self.text.op(&[0x66], true, &[0x0f, 0x6e], to, rm);
            }
            Place::Vector(number) if number == to => {}
            Place::Vector(number) => self.sse(&[], 0x28, to, number),
            Place::General(number) => {
                let rm = self::reg(number);
                self.text.op(&[0x66], true, &[0x0f, 0x6e], to, rm);
            }
            Place::Slot(slot) => {
                let scalar = self::scalar(register.ty);
                let at = self::slot(slot);
                self.text.op(scalar, false, &[0x0f, 0x10], to, at);
            }
        }
        Ok(())
    }

    /// Stores the float of the register `xmm` of the number `from` into the
    /// place of `register`.
    fn fput(&mut self, from: u8, register: Register) -> Result<()> {
        match self.place(register)? {
            Place::Known(_) => {}
            Place::Vector(number) if number == from => {}
            Place::Vector(number) => self.sse(&[], 0x28, number, from),
            Place::General(number) => {
                // movq to, xmm
                let rm = self::reg(number);
                self.text.op(&[0x66], true, &[0x0f, 0x7e], from, rm);
            }
            Place::Slot(slot) => {
                let scalar = self::scalar(register.ty);
                let at = self::slot(slot);
                self.text.op(scalar, false, &[0x0f, 0x11], from, at);
            }
        }
        Ok(())
    }

    /// Writes `op to, from` of the integer opcode `code` over two integer
    /// registers.
    fn alu(&mut self, code: u8, wide: bool, to: u8, from: u8) {
        self.text.op(&[], wide, &[code], from, self::reg(to));
    }

    /// Writes `setcc al` of `code` and widens `al` into `eax`.
    fn flag(&mut self, code: u8) {
        self.set(code, RAX);
        self.text.op(&[], false, &[0x0f, 0xb6], RAX, self::reg(RAX));
    }

    /// Writes `setcc` of `code` into the low byte of the register `to`.
    fn set(&mut self, code: u8, to: u8) {
        self.text
            .op(&[], false, &[0x0f, 0x90 | code], 0, self::reg(to));
    }

    /// Writes the SSE operation `0f code` of the prefixes from the register
    /// `xmm` of the number `from` into that of `to`.
    fn sse(&mut self, prefixes: &[u8], code: u8, to: u8, from: u8) {
        self.text
            .op(prefixes, false, &[0x0f, code], to, self::reg(from));
    }

    /// Writes `ucomiss` or `ucomisd` of the registers `xmm` of the numbers
    /// `a` and `b`.
    fn ucomis(&mut self, ty: Type, a: u8, b: u8) {
        let prefixes: &[u8] = if ty == Type::F64 { &[0x66] } else { &[] };
        self.sse(prefixes, 0x2e, a, b);
    }

    /// Loads the float `x` of `ty` into the register `xmm` of the number
    /// `to`, through `rcx`.
    fn number(&mut self, to: u8, ty: Type, x: f64) {
        self.text.constant(RCX, self::float_bits(ty, x));
        let wide = self::wide(ty);
        self.text
            .op(&[0x66], wide, &[0x0f, 0x6e], to, self::reg(RCX));
    }

    /// Loads the bytes `access` reaches at `at` into the integer register
    /// `to`, zero above them.
    fn widen(&mut self, to: u8, bytes: Bytes, at: Operand) {
        let (wide, opcode): (bool, &[u8]) = match bytes {
            Bytes::One => (false, &[0x0f, 0xb6]),
            Bytes::Two => (false, &[0x0f, 0xb7]),
            Bytes::Four => (false, &[0x8b]),
            Bytes::Eight => (true, &[0x8b]),
        };
        self.text.op(&[], wide, opcode, to, at);
    }

    /// Clears the bits of the integer register `to` above `bytes`.
    fn zero(&mut self, to: u8, bytes: Bytes) {
        let opcode: &[u8] = match bytes {
            Bytes::One => &[0x0f, 0xb6],
            Bytes::Two => &[0x0f, 0xb7],
            Bytes::Four => &[0x89],
            Bytes::Eight => return,
        };
        self.text.op(&[], false, opcode, to, self::reg(to));
    }

    /// Writes the float operations of `Binary`.
    fn float(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        let scalar = self::scalar(ty);
        match op {
            Binary::Min | Binary::Max => {
                // ucomis; jp unordered; jne ordered; orps or andps over the
                // equal pair, which orders -0 below +0; minss or maxss over
                // the ordered pair; addss over the unordered pair, which
                // answers NaN
                let min = op == Binary::Min;
                self.fget(XMM0, a)?;
                self.fget(XMM1, b)?;
                self.ucomis(ty, XMM0, XMM1);
                let unordered = self.text.ahead(Some(P));
                let ordered = self.text.ahead(Some(NE));
                self.sse(&[], if min { 0x56 } else { 0x54 }, XMM0, XMM1);
                let equal = self.text.ahead(None);
                self.text.land(ordered);
                self.sse(scalar, if min { 0x5d } else { 0x5f }, XMM0, XMM1);
                let picked = self.text.ahead(None);
                self.text.land(unordered);
                self.sse(scalar, 0x58, XMM0, XMM1);
                self.text.land(equal);
                self.text.land(picked);
                self.fput(XMM0, to)
            }
            Binary::Copysign => {
                // and rcx, rdx; invert rdx; and rax, rdx; or rax, rcx over
                // the mask of the sign in rdx
                let wide = self::wide(ty);
                self.get(RAX, a)?;
                self.get(RCX, b)?;
                self.text.constant(RDX, 1 << (self::bits(ty) - 1));
                self.alu(0x21, wide, RCX, RDX);
                self.text.op(&[], wide, &[0xf7], 2, self::reg(RDX));
                self.alu(0x21, wide, RAX, RDX);
                self.alu(0x09, wide, RAX, RCX);
                self.put(RAX, to)
            }
            _ => {
                let code = match op {
                    Binary::Add => 0x58,
                    Binary::Mul => 0x59,
                    Binary::Sub => 0x5c,
                    _ => 0x5e,
                };
                let into = match self.place(to)? {
                    Place::Vector(number)
                        if self.place(b)? != Place::Vector(number) =>
                    {
                        number
                    }
                    _ => XMM0,
                };
                self.fget(into, a)?;
                let at = self.float_operand(b, XMM1)?;
                self.text.op(scalar, false, &[0x0f, code], into, at);
                self.fput(into, to)
            }
        }
    }

    /// Writes the integer division `op` of `rax` by `rcx` into `to`: a zero
    /// divisor traps, and so does the quotient of the least value by `-1`,
    /// whose remainder answers zero.
    fn divide(&mut self, op: Binary, wide: bool, to: Register) -> Result<()> {
        // the flags of rcx; jz trap
        self.alu(0x85, wide, RCX, RCX);
        self.text.jump(Some(E), Target::Trap);
        let signed = matches!(op, Binary::DivS | Binary::RemS);
        let mut done = None;
        if signed {
            // cmp rcx, -1; jne ordinary
            self.text.op(&[], wide, &[0x83], 7, self::reg(RCX));
            self.text.put(&[0xff]);
            let ordinary = self.text.ahead(Some(NE));
            if op == Binary::DivS {
                // cmp rax, least; je trap
                let least = if wide { 1 << 63 } else { 1 << 31 };
                self.text.constant(RDX, least);
                self.alu(0x39, wide, RAX, RDX);
                self.text.jump(Some(E), Target::Trap);
            } else {
                // xor edx, edx; jmp done
                self.text.put(&[0x31, 0xd2]);
                done = Some(self.text.ahead(None));
            }
            self.text.land(ordinary);
            // cdq or cqo
            self.text.put(if wide { &[0x48, 0x99] } else { &[0x99] });
        } else {
            // xor edx, edx
            self.text.put(&[0x31, 0xd2]);
        }
        // idiv rcx or div rcx
        let code = if signed { 7 } else { 6 };
        self.text.op(&[], wide, &[0xf7], code, self::reg(RCX));
        if let Some(done) = done {
            self.text.land(done);
        }
        let quotient = matches!(op, Binary::DivS | Binary::DivU);
        self.put(if quotient { RAX } else { RDX }, to)
    }

    /// Writes `FloatU`, the float of an unsigned integer.
    fn unsigned(&mut self, to: Register, from: Register) -> Result<()> {
        let scalar = self::scalar(to.ty);
        let cvtsi2s = [0x0f, 0x2a];
        if from.ty == Type::I32 {
            // mov eax, [slot]; cvtsi2s xmm0, rax
            self.get(RAX, from)?;
            self.text.op(scalar, true, &cvtsi2s, XMM0, self::reg(RAX));
            return self.fput(XMM0, to);
        }
        // the flags of rax; js high; cvtsi2s xmm0, rax; jmp done; high: the
        // float of the halved value with its low bit kept, doubled
        self.load(RAX, from)?;
        self.alu(0x85, true, RAX, RAX);
        let high = self.text.ahead(Some(S));
        self.text.op(scalar, true, &cvtsi2s, XMM0, self::reg(RAX));
        let done = self.text.ahead(None);
        self.text.land(high);
        // mov rcx, rax; shr rcx, 1; and eax, 1; or rcx, rax
        self.text.op(&[], true, &[0x89], RAX, self::reg(RCX));
        self.text.op(&[], true, &[0xd1], 5, self::reg(RCX));
        self.text.op(&[], false, &[0x83], 4, self::reg(RAX));
        self.text.put(&[1]);
        self.alu(0x09, true, RCX, RAX);
        // cvtsi2s xmm0, rcx; adds xmm0, xmm0
        self.text.op(scalar, true, &cvtsi2s, XMM0, self::reg(RCX));
        self.sse(scalar, 0x58, XMM0, XMM0);
        self.text.land(done);
        self.fput(XMM0, to)
    }

    /// Writes the truncations of a float into an integer: the trapping forms
    /// trap at NaN and past the range of `to`, and the saturating forms
    /// answer zero at NaN and the nearest bound past the range.
    fn truncate(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let (ty, wide) = (from.ty, self::wide(to.ty));
        let bits = self::bits(to.ty);
        let half = self::power(bits - 1);
        let full = self::power(bits);
        let scalar = self::scalar(ty);
        self.fget(XMM0, from)?;
        match op {
            Convert::TruncS => {
                // The least bound admits `-2^(bits-1) - 1 < x` where that
                // bound holds in `ty`, and `-2^(bits-1) <= x` elsewhere.
                let strict = ty == Type::F64 && !wide;
                self.number(XMM1, ty, -half - f64::from(u8::from(strict)));
                self.ucomis(ty, XMM0, XMM1);
                let below = if strict { BE } else { B };
                self.text.jump(Some(below), Target::Trap);
                self.number(XMM1, ty, half);
                self.ucomis(ty, XMM1, XMM0);
                self.text.jump(Some(BE), Target::Trap);
                self.cvtt(scalar, wide);
            }
            Convert::TruncU => {
                self.number(XMM1, ty, -1.0);
                self.ucomis(ty, XMM0, XMM1);
                self.text.jump(Some(BE), Target::Trap);
                self.number(XMM1, ty, full);
                self.ucomis(ty, XMM1, XMM0);
                self.text.jump(Some(BE), Target::Trap);
                self.whole(ty, wide);
            }
            Convert::TruncSatS => {
                // cvtt answers the least value below the range; the greatest
                // value lands from `2^(bits-1)` on, and zero at NaN
                self.cvtt(scalar, wide);
                self.number(XMM1, ty, half);
                self.ucomis(ty, XMM0, XMM1);
                let unordered = self.text.ahead(Some(P));
                let kept = self.text.ahead(Some(B));
                self.text.constant(RAX, (1 << (bits - 1)) - 1);
                let greatest = self.text.ahead(None);
                self.text.land(unordered);
                self.text.put(&[0x31, 0xc0]);
                self.text.land(kept);
                self.text.land(greatest);
            }
            _ => {
                // xorps xmm1, xmm1: zero at NaN and from zero down, the
                // greatest value from `2^bits` on
                self.sse(&[], 0x57, XMM1, XMM1);
                self.ucomis(ty, XMM0, XMM1);
                let unordered = self.text.ahead(Some(P));
                let low = self.text.ahead(Some(BE));
                self.number(XMM1, ty, full);
                self.ucomis(ty, XMM0, XMM1);
                let high = self.text.ahead(Some(AE));
                self.whole(ty, wide);
                let done = self.text.ahead(None);
                self.text.land(high);
                self.text.constant(RAX, u64::MAX >> (64 - bits));
                let greatest = self.text.ahead(None);
                self.text.land(unordered);
                self.text.land(low);
                self.text.put(&[0x31, 0xc0]);
                self.text.land(done);
                self.text.land(greatest);
            }
        }
        self.put(RAX, to)
    }

    /// Writes `cvttss2si` or `cvttsd2si` of `xmm0` into `rax`, in 64 bits
    /// where `wide` holds.
    fn cvtt(&mut self, scalar: &[u8], wide: bool) {
        self.text
            .op(scalar, wide, &[0x0f, 0x2c], RAX, self::reg(XMM0));
    }

    /// Writes the unsigned whole number of `xmm0`, which lies in the range of
    /// the target, into `rax`.
    fn whole(&mut self, ty: Type, wide: bool) {
        let scalar = self::scalar(ty);
        if !wide {
            return self.cvtt(scalar, true);
        }
        // From `2^63` on: cvtt of `x - 2^63` with the top bit set again.
        self.number(XMM1, ty, self::power(63));
        self.ucomis(ty, XMM0, XMM1);
        let high = self.text.ahead(Some(AE));
        self.cvtt(scalar, true);
        let done = self.text.ahead(None);
        self.text.land(high);
        self.sse(scalar, 0x5c, XMM0, XMM1);
        self.cvtt(scalar, true);
        self.text.constant(RCX, 1 << 63);
        self.alu(0x31, true, RAX, RCX);
        self.text.land(done);
    }
}

/// Answers the registers and the labels `instruction` names.
pub(crate) fn names(instruction: &Instruction) -> (Vec<Register>, Vec<Label>) {
    let labels = match *instruction {
        Instruction::Label(label)
        | Instruction::Jump(label)
        | Instruction::Branch { to: label, .. } => vec![label],
        Instruction::Switch {
            ref targets,
            default,
            ..
        } => [targets.as_slice(), &[default]].concat(),
        _ => Vec::new(),
    };
    let registers = match *instruction {
        Instruction::Label(_)
        | Instruction::Jump(_)
        | Instruction::Trap
        | Instruction::Fence
        | Instruction::DataDrop { .. }
        | Instruction::ElemDrop { .. } => Vec::new(),
        Instruction::Branch { condition: a, .. }
        | Instruction::Switch { index: a, .. }
        | Instruction::Const { to: a, .. }
        | Instruction::GlobalGet { to: a, .. }
        | Instruction::GlobalSet { from: a, .. }
        | Instruction::MemorySize { to: a }
        | Instruction::TableSize { to: a, .. } => vec![a],
        Instruction::Call {
            ref arguments,
            ref results,
            ..
        }
        | Instruction::Host {
            ref arguments,
            ref results,
            ..
        } => [arguments.as_slice(), results.as_slice()].concat(),
        Instruction::CallIndirect {
            callee,
            ref arguments,
            ref results,
        } => [&[callee], arguments.as_slice(), results.as_slice()].concat(),
        Instruction::Return(ref values) => values.clone(),
        Instruction::Move { to: a, from: b }
        | Instruction::Unary { to: a, from: b, .. }
        | Instruction::Convert { to: a, from: b, .. }
        | Instruction::MemoryGrow { to: a, pages: b }
        | Instruction::TableGet {
            to: a, index: b, ..
        }
        | Instruction::TableSet {
            index: a, from: b, ..
        }
        | Instruction::Load {
            to: a,
            access: Access { address: b, .. },
            ..
        }
        | Instruction::Store {
            from: a,
            access: Access { address: b, .. },
        } => vec![a, b],
        Instruction::Binary {
            to: a, a: b, b: c, ..
        }
        | Instruction::Compare {
            to: a, a: b, b: c, ..
        }
        | Instruction::Atomic {
            to: a,
            access: Access { address: b, .. },
            value: c,
            ..
        }
        | Instruction::MemoryCopy {
            to: a,
            from: b,
            length: c,
        }
        | Instruction::MemoryFill {
            to: a,
            value: b,
            length: c,
        }
        | Instruction::MemoryInit {
            to: a,
            from: b,
            length: c,
            ..
        }
        | Instruction::Notify {
            to: a,
            access: Access { address: b, .. },
            count: c,
        }
        | Instruction::TableGrow {
            to: a,
            value: b,
            count: c,
            ..
        }
        | Instruction::TableFill {
            to: a,
            value: b,
            count: c,
            ..
        }
        | Instruction::TableCopy {
            to: a,
            from: b,
            count: c,
            ..
        }
        | Instruction::TableInit {
            to: a,
            from: b,
            count: c,
            ..
        } => vec![a, b, c],
        Instruction::Select {
            to: a,
            condition: b,
            then: c,
            otherwise: d,
        }
        | Instruction::Exchange {
            to: a,
            access: Access { address: b, .. },
            expected: c,
            replacement: d,
        }
        | Instruction::Wait {
            to: a,
            access: Access { address: b, .. },
            expected: c,
            timeout: d,
        } => vec![a, b, c, d],
    };
    (registers, labels)
}

/// Answers the landing of the jump at `at` of `body` where `label` lands
/// right after it.
fn past(body: &[Instruction], at: usize, label: Label) -> Option<Label> {
    match (body.get(at), body.get(at + 1)) {
        (Some(&Instruction::Jump(past)), Some(&Instruction::Label(next)))
            if next == label =>
        {
            Some(past)
        }
        _ => None,
    }
}

/// Answers the condition code `op` sets over values of `ty`, and whether
/// the comparison reads its operands the other way round.
fn condition(op: Compare, ty: Type) -> Result<(u8, bool)> {
    Ok(match (op, ty.float()) {
        (Compare::Eq, _) => (E, false),
        (Compare::Ne, _) => (NE, false),
        (Compare::LtS, false) => (L, false),
        (Compare::LtU, false) => (B, false),
        (Compare::GtS, false) => (G, false),
        (Compare::GtU, false) => (A, false),
        (Compare::LeS, false) => (LE, false),
        (Compare::LeU, false) => (BE, false),
        (Compare::GeS, false) => (GE, false),
        (Compare::GeU, false) => (AE, false),
        (Compare::Gt, true) => (A, false),
        (Compare::Ge, true) => (AE, false),
        (Compare::Lt, true) => (A, true),
        (Compare::Le, true) => (AE, true),
        _ => bail!(InvalidData, "{op:?} lies outside {ty:?}"),
    })
}

/// Answers the registers of `registers` renumbered as the passed words they
/// cross in, from the word `first` on.
fn numbered(registers: &[Register], first: usize) -> Vec<Register> {
    (first..)
        .zip(registers)
        .map(|(k, each)| Register {
            index: u32::try_from(k).unwrap_or(u32::MAX),
            ty: each.ty,
        })
        .collect()
}

/// Answers the bits of the float `x` of `ty`.
#[expect(
    clippy::as_conversions,
    reason = "`as` rounds the bound to the float of the target"
)]
fn float_bits(ty: Type, x: f64) -> u64 {
    match ty {
        Type::F32 => u64::from((x as f32).to_bits()),
        _ => x.to_bits(),
    }
}

/// Answers the count of bits one value of `ty` spans.
fn bits(ty: Type) -> u64 {
    8 * u64::from(ty.bytes().count())
}

/// Answers the operand of the bytes at `base + index · 2^scale +
/// displacement`.
const fn memory(
    base: u8,
    index: Option<(u8, u8)>,
    displacement: i64,
) -> Operand {
    Operand::Memory {
        base,
        index,
        displacement,
    }
}

/// Answers `2^exponent` as a float.
fn power(exponent: u64) -> f64 {
    f64::from_bits((1023 + exponent) << 52)
}

/// Answers the operand of the integer register `number`.
const fn reg(number: u8) -> Operand {
    Operand::Register(number)
}

/// Answers the operand of the slot `slot` of the frame at `rsp`.
pub(crate) fn slot(slot: u32) -> Operand {
    self::memory(RSP, None, i64::from(slot) * 8)
}

/// Answers the prefix of the scalar float operations of `ty`.
fn scalar(ty: Type) -> &'static [u8] {
    if ty == Type::F64 { &[0xf2] } else { &[0xf3] }
}

/// Answers the prefixes, the width and the opcode of an access of `bytes`
/// from the opcodes of the byte form and of the other forms, `lock` leading
/// where `locked` holds.
fn sized(
    bytes: Bytes,
    [byte, other]: [u8; 2],
    locked: bool,
) -> (&'static [u8], bool, u8) {
    let prefixes: &'static [u8] = match (bytes, locked) {
        (Bytes::Two, false) => &[0x66],
        (Bytes::Two, true) => &[0xf0, 0x66],
        (_, false) => &[],
        (_, true) => &[0xf0],
    };
    let code = if bytes == Bytes::One { byte } else { other };
    (prefixes, bytes == Bytes::Eight, code)
}

/// Answers the operand of the passed word at `displacement` from `rdx`.
const fn word(displacement: i64) -> Operand {
    self::memory(RDX, None, displacement)
}

/// Answers `true` for the types of 64 bits.
fn wide(ty: Type) -> bool {
    ty.bytes() == Bytes::Eight
}
