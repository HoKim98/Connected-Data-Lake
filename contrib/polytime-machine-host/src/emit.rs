//! The x86-64 spelling of every PolyASM instruction on the host.
//!
//! Each virtual register holds one eight-byte slot of the frame at `rbx`. A
//! base instruction loads its operands from their slots into `rax`, `rcx`,
//! `rdx`, `xmm0` and `xmm1`, applies the x86-64 instructions of its operation
//! and stores the answer into the slot of its target. Linear memory lies at
//! `r15`, each guest address passes through `rsi`, and the state lies at
//! `r14`. A complex instruction, a global, the growth of linear memory and an
//! import call the engine entry with the record and the ticket of the
//! instruction. The code reaches the second level of x86-64, whose SSE4.1
//! rounds floats and whose POPCNT counts bits.

use ::alloc::{vec, vec::Vec};
use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Gemm, Instruction,
        Label, Register, Type, Unary, Value,
    },
    machine::Emitter,
};
use ::wasm_direct_core::{error::bail, primitive::ShortPrimitive};

use crate::{
    HostMachine,
    consts::{
        A, AE, B, BE, BYTES, E, ENTRIES, G, GE, L, LE, MEMORY, NE, NP, P, R14,
        R15, RAX, RBX, RCX, RDI, RDX, RECORDS, REGISTERS, RSI, S, SERVE, WORDS,
        XMM0, XMM1,
    },
    engine,
    text::{Operand, Target, field},
};

/// Writes every instruction as x86-64 code over the frame of the open record,
/// each complex instruction through the engines of the machine.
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
        self.text.name(to);
        self.text.jump(None, Target::Label(to));
        Ok(())
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        self.get(RAX, condition)?;
        self.alu(0x85, self::wide(condition.ty), RAX, RAX);
        self.text.name(to);
        self.text.jump(Some(NE), Target::Label(to));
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
        self.text.name(default);
        self.text.jump(Some(AE), Target::Label(default));
        // lea rcx, [rip + table]
        self.text.put(&[0x48, 0x8d, 0x0d]);
        let table = self.text.hole();
        // movsxd rax, [rcx + 4 · rax]; add rax, rcx; jmp rax
        let entry = self::memory(RCX, Some((RAX, 2)), 0);
        self.text.op(&[], true, &[0x63], RAX, entry);
        self.alu(0x01, true, RAX, RCX);
        self.text.op(&[], false, &[0xff], 4, self::reg(RAX));
        self.text.land(table);
        self.text.table(targets);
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
        self.pass(arguments)?;
        // mov rax, [r14 + entries]; mov ecx, record; mov rdi, r14
        self.text.op(&[], true, &[0x8b], RAX, field(ENTRIES));
        self.text.constant(RCX, u64::from(record));
        self.text.op(&[], true, &[0x89], R14, self::reg(RDI));
        // call [rax + 8 · rcx]
        let entry = self::memory(RAX, Some((RCX, 3)), 0);
        self.text.op(&[], false, &[0xff], 2, entry);
        self.resume();
        self.take(results)
    }

    fn emit_call_indirect(
        &mut self,
        callee: Register,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        self.pass(arguments)?;
        self.get(RAX, callee)?;
        // cmp rax, [r14 + records]; jae trap
        self.text.op(&[], true, &[0x3b], RAX, field(RECORDS));
        self.text.jump(Some(AE), Target::Trap);
        // mov rcx, [r14 + entries]; mov rdi, r14; call [rcx + 8 · rax]
        self.text.op(&[], true, &[0x8b], RCX, field(ENTRIES));
        self.text.op(&[], true, &[0x89], R14, self::reg(RDI));
        let entry = self::memory(RCX, Some((RAX, 3)), 0);
        self.text.op(&[], false, &[0xff], 2, entry);
        self.resume();
        self.take(results)
    }

    fn emit_host(
        &mut self,
        import: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        self.serve(Instruction::Host {
            import,
            arguments: arguments.to_vec(),
            results: results.to_vec(),
        })
    }

    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        self.pass(values)?;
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
        self.text.constant(RAX, engine::bits(value));
        self.put(RAX, to)
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        self.load(RAX, from)?;
        self.put(RAX, to)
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
                let at = self.slot(from)?;
                let code = if op == Unary::Extend8S { 0xbe } else { 0xbf };
                self.text.op(&[], wide, &[0x0f, code], RAX, at);
            }
            Unary::Extend32S => {
                let at = self.slot(from)?;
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
                let at = self.slot(from)?;
                let scalar = self::scalar(ty);
                self.text.op(scalar, false, &[0x0f, 0x51], XMM0, at);
                return self.fput(XMM0, to);
            }
            Unary::Ceil | Unary::Floor | Unary::Trunc | Unary::Nearest => {
                // roundss or roundsd with the mode and the precision mask
                let mode = match op {
                    Unary::Nearest => 0x8,
                    Unary::Floor => 0x9,
                    Unary::Ceil => 0xa,
                    _ => 0xb,
                };
                let at = self.slot(from)?;
                let round = [0x0f, 0x3a, if wide { 0x0b } else { 0x0a }];
                self.text.op(&[0x66], false, &round, XMM0, at);
                self.text.put(&[mode]);
                return self.fput(XMM0, to);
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
        self.get(RAX, a)?;
        self.get(RCX, b)?;
        match op {
            Binary::Mul => {
                self.text.op(&[], wide, &[0x0f, 0xaf], RAX, self::reg(RCX));
            }
            Binary::Shl
            | Binary::ShrS
            | Binary::ShrU
            | Binary::Rotl
            | Binary::Rotr => {
                // shl, sar, shr, rol or ror rax, cl
                let code = match op {
                    Binary::Shl => 4,
                    Binary::ShrS => 7,
                    Binary::ShrU => 5,
                    Binary::Rotl => 0,
                    _ => 1,
                };
                self.text.op(&[], wide, &[0xd3], code, self::reg(RAX));
            }
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU => {
                return self.divide(op, wide, to);
            }
            _ => {
                let code = match op {
                    Binary::Add => 0x01,
                    Binary::Sub => 0x29,
                    Binary::And => 0x21,
                    Binary::Or => 0x09,
                    _ => 0x31,
                };
                self.alu(code, wide, RAX, RCX);
            }
        }
        self.put(RAX, to)
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        let (code, swap) = match (op, ty.float()) {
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
        };
        if !ty.float() {
            self.get(RAX, a)?;
            self.get(RCX, b)?;
            self.alu(0x39, self::wide(ty), RAX, RCX);
            self.flag(code);
            return self.put(RAX, to);
        }
        self.fget(XMM0, a)?;
        self.fget(XMM1, b)?;
        if swap {
            self.ucomis(ty, XMM1, XMM0);
        } else {
            self.ucomis(ty, XMM0, XMM1);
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
                // mov eax, [slot]
                let at = self.slot(from)?;
                self.text.op(&[], false, &[0x8b], RAX, at);
            }
            (Convert::ExtendS, false, false)
                if !same && source == Type::I32 =>
            {
                // movsxd rax, [slot]
                let at = self.slot(from)?;
                self.text.op(&[], true, &[0x63], RAX, at);
            }
            (Convert::Reinterpret, float, _)
                if same && float != target.float() =>
            {
                self.get(RAX, from)?;
            }
            (Convert::FloatS, false, true) => {
                let at = self.slot(from)?;
                let scalar = self::scalar(target);
                let wide = self::wide(source);
                self.text.op(scalar, wide, &[0x0f, 0x2a], XMM0, at);
                return self.fput(XMM0, to);
            }
            (Convert::FloatU, false, true) => return self.unsigned(to, from),
            (Convert::Demote, true, true) if source == Type::F64 && !same => {
                let at = self.slot(from)?;
                self.text.op(&[0xf2], false, &[0x0f, 0x5a], XMM0, at);
                return self.fput(XMM0, to);
            }
            (Convert::Promote, true, true) if source == Type::F32 && !same => {
                let at = self.slot(from)?;
                self.text.op(&[0xf3], false, &[0x0f, 0x5a], XMM0, at);
                return self.fput(XMM0, to);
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
        self.text.op(&[], wide, opcode, RAX, at);
        self.put(RAX, to)
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        let at = self.address(access)?;
        self.load(RCX, from)?;
        // xchg for the sequential consistency of an atomic store, mov
        // elsewhere
        let codes = if access.atomic {
            [0x86, 0x87]
        } else {
            [0x88, 0x89]
        };
        let (prefixes, wide, code) = self::sized(access.bytes, codes, false);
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
        self.serve(Instruction::GlobalGet { to, global })
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        self.serve(Instruction::GlobalSet { global, from })
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        // mov rax, [r14 + bytes]; shr rax, the bits of one page
        self.text.op(&[], true, &[0x8b], RAX, field(BYTES));
        self.text.op(&[], true, &[0xc1], 5, self::reg(RAX));
        self.text.put(&PAGE.trailing_zeros().to_le_bytes()[..1]);
        self.put(RAX, to)
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        self.serve(Instruction::MemoryGrow { to, pages })
    }

    fn emit_memory_copy(
        &mut self,
        to: Register,
        from: Register,
        length: Register,
    ) -> Result<()> {
        self.serve(Instruction::MemoryCopy { to, from, length })
    }

    fn emit_memory_fill(
        &mut self,
        to: Register,
        value: Register,
        length: Register,
    ) -> Result<()> {
        self.serve(Instruction::MemoryFill { to, value, length })
    }

    fn emit_exp(&mut self, to: Register, from: Register) -> Result<()> {
        if !to.ty.float() {
            bail!(InvalidData, "Exp lies outside {:?}", to.ty)
        }
        self.serve(Instruction::Exp { to, from })
    }

    fn emit_map(
        &mut self,
        op: Unary,
        element: Type,
        to: Register,
        from: Register,
        count: Register,
    ) -> Result<()> {
        if !engine::spells_unary(op, element) {
            bail!(InvalidData, "{op:?} lies outside {element:?}")
        }
        self.serve(Instruction::Map {
            op,
            element,
            to,
            from,
            count,
        })
    }

    fn emit_zip(
        &mut self,
        op: Binary,
        element: Type,
        to: Register,
        a: Register,
        b: Register,
        count: Register,
    ) -> Result<()> {
        if !engine::spells_binary(op, element) {
            bail!(InvalidData, "{op:?} lies outside {element:?}")
        }
        self.serve(Instruction::Zip {
            op,
            element,
            to,
            a,
            b,
            count,
        })
    }

    fn emit_reduce(
        &mut self,
        op: Binary,
        to: Register,
        from: Register,
        count: Register,
    ) -> Result<()> {
        if !engine::spells_binary(op, to.ty) {
            bail!(InvalidData, "{op:?} lies outside {:?}", to.ty)
        }
        self.serve(Instruction::Reduce {
            op,
            to,
            from,
            count,
        })
    }

    fn emit_dot(
        &mut self,
        to: Register,
        a: Register,
        b: Register,
        count: Register,
    ) -> Result<()> {
        self.serve(Instruction::Dot { to, a, b, count })
    }

    fn emit_axpy(
        &mut self,
        alpha: Register,
        x: Register,
        y: Register,
        count: Register,
    ) -> Result<()> {
        self.serve(Instruction::Axpy { alpha, x, y, count })
    }

    fn emit_gemm(&mut self, gemm: &Gemm) -> Result<()> {
        self.serve(Instruction::Gemm(*gemm))
    }

    fn emit_softmax(
        &mut self,
        element: Type,
        to: Register,
        from: Register,
        count: Register,
    ) -> Result<()> {
        if !element.float() {
            bail!(InvalidData, "Softmax lies outside {element:?}")
        }
        self.serve(Instruction::Softmax {
            element,
            to,
            from,
            count,
        })
    }
}

impl HostMachine {
    /// Writes the words a call passes or a return answers from `registers`.
    fn pass(&mut self, registers: &[Register]) -> Result<()> {
        self.words(registers.len())?;
        // mov rdx, [r14 + words]; mov rax, [slot]; mov [rdx + 8 · k], rax
        self.text.op(&[], true, &[0x8b], RDX, field(WORDS));
        for (k, &register) in (0..).step_by(8).zip(registers) {
            self.load(RAX, register)?;
            self.text.op(&[], true, &[0x89], RAX, self::word(k));
        }
        Ok(())
    }

    /// Reads the words a call passes or a return answers into `registers`.
    pub(crate) fn take(&mut self, registers: &[Register]) -> Result<()> {
        self.words(registers.len())?;
        // mov rdx, [r14 + words]; mov rax, [rdx + 8 · k]; mov [slot], rax
        self.text.op(&[], true, &[0x8b], RDX, field(WORDS));
        for (k, &register) in (0..).step_by(8).zip(registers) {
            self.text.op(&[], true, &[0x8b], RAX, self::word(k));
            self.put(RAX, register)?;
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
        }
        Ok(())
    }

    /// Writes the return from a call: the address of linear memory again,
    /// and the exit of a status other than zero.
    fn resume(&mut self) {
        // mov r15, [r14 + memory]; the flags of eax; jnz exit
        self.text.op(&[], true, &[0x8b], R15, field(MEMORY));
        self.alu(0x85, false, RAX, RAX);
        self.text.jump(Some(NE), Target::Exit);
    }

    /// Writes the call of the engine entry over `instruction`.
    fn serve(&mut self, instruction: Instruction) -> Result<()> {
        let (registers, _) = self::names(&instruction);
        for register in registers {
            self.slot(register)?;
        }
        let record = self.open.and_then(|k| u32::try_from(k).ok());
        let Some(record) = record else {
            bail!(InvalidInput, "an instruction arrives outside a record")
        };
        let Ok(ticket) = u32::try_from(self.text.services.len()) else {
            bail!(InvalidInput, "record {record} serves past u32::MAX tickets")
        };
        self.text.services.push(instruction);
        // mov rdi, r14; mov rsi, rbx; mov edx, record; mov ecx, ticket;
        // call [r14 + serve]
        self.text.op(&[], true, &[0x89], R14, self::reg(RDI));
        self.text.op(&[], true, &[0x89], RBX, self::reg(RSI));
        self.text.constant(RDX, u64::from(record));
        self.text.constant(RCX, u64::from(ticket));
        self.text.op(&[], false, &[0xff], 2, field(SERVE));
        self.resume();
        Ok(())
    }

    /// Writes the guest address of `access` into `rsi` and answers the
    /// operand of linear memory it reaches. An atomic access traps off the
    /// alignment of its bytes.
    fn address(&mut self, access: Access) -> Result<Operand> {
        self.get(RSI, access.address)?;
        let near = i32::try_from(access.offset).ok();
        if let Some(near) = near.filter(|_| !access.atomic) {
            return Ok(self::memory(R15, Some((RSI, 0)), i64::from(near)));
        }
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

    /// Answers the slot of `register`, raising the frame over it.
    fn slot(&mut self, register: Register) -> Result<Operand> {
        let index = register.index;
        if index >= REGISTERS {
            bail!(InvalidInput, "register {index} lies past the frame")
        }
        self.text.raise(register);
        let displacement = i64::from(register.index) * 8;
        Ok(self::memory(RBX, None, displacement))
    }

    /// Loads the bits of `register` at the width of its type into the
    /// integer register `to`.
    fn get(&mut self, to: u8, register: Register) -> Result<()> {
        let at = self.slot(register)?;
        self.text.op(&[], self::wide(register.ty), &[0x8b], to, at);
        Ok(())
    }

    /// Loads the whole slot of `register` into the integer register `to`.
    fn load(&mut self, to: u8, register: Register) -> Result<()> {
        let at = self.slot(register)?;
        self.text.op(&[], true, &[0x8b], to, at);
        Ok(())
    }

    /// Stores the integer register `from` into the whole slot of `register`.
    fn put(&mut self, from: u8, register: Register) -> Result<()> {
        let at = self.slot(register)?;
        self.text.op(&[], true, &[0x89], from, at);
        Ok(())
    }

    /// Loads the float `register` holds into the register `xmm` of the
    /// number `to`.
    fn fget(&mut self, to: u8, register: Register) -> Result<()> {
        let at = self.slot(register)?;
        let scalar = self::scalar(register.ty);
        self.text.op(scalar, false, &[0x0f, 0x10], to, at);
        Ok(())
    }

    /// Stores the float of the register `xmm` of the number `from` into
    /// `register`.
    fn fput(&mut self, from: u8, register: Register) -> Result<()> {
        let at = self.slot(register)?;
        let scalar = self::scalar(register.ty);
        self.text.op(scalar, false, &[0x0f, 0x11], from, at);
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
                self.fget(XMM0, a)?;
                let at = self.slot(b)?;
                self.text.op(scalar, false, &[0x0f, code], XMM0, at);
                self.fput(XMM0, to)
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
        | Instruction::Fence => Vec::new(),
        Instruction::Branch { condition: a, .. }
        | Instruction::Switch { index: a, .. }
        | Instruction::Const { to: a, .. }
        | Instruction::GlobalGet { to: a, .. }
        | Instruction::GlobalSet { from: a, .. }
        | Instruction::MemorySize { to: a } => vec![a],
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
        | Instruction::Exp { to: a, from: b }
        | Instruction::MemoryGrow { to: a, pages: b }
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
        | Instruction::Map {
            to: a,
            from: b,
            count: c,
            ..
        }
        | Instruction::Reduce {
            to: a,
            from: b,
            count: c,
            ..
        }
        | Instruction::Softmax {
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
        | Instruction::Zip {
            to: a,
            a: b,
            b: c,
            count: d,
            ..
        }
        | Instruction::Dot {
            to: a,
            a: b,
            b: c,
            count: d,
        }
        | Instruction::Axpy {
            alpha: a,
            x: b,
            y: c,
            count: d,
        } => vec![a, b, c, d],
        Instruction::Gemm(Gemm {
            rows,
            columns,
            depth,
            a,
            b,
            c,
            ..
        }) => vec![
            rows, columns, depth, a.address, a.stride, b.address, b.stride,
            c.address, c.stride,
        ],
    };
    (registers, labels)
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
