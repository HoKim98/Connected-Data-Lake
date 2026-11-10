//! The A64 spelling of every PolyASM instruction: each instruction reads its
//! operands from the slots of the frame into scratch registers, writes its
//! instructions over them, and writes its answer into its slot.

use ::alloc::vec::Vec;
use ::core::{fmt::Debug, mem::take};

use ::polytime_core::{
    Result,
    consts::PAGE,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Label, Register, Type,
        Unary, Value,
    },
    machine::Emitter,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive, SplitPrimitive, U64Primitive},
};

use crate::{
    DpuMachine, Function,
    a64::{Alu, Cvt, Fp1, Fp2, Kind, Offset, Op, Target, Update},
    consts::{
        A, B, BOUNDS_F32, BOUNDS_F64, C, EQ, EXCHANGE, FP, GE, GLOBALS, GT, HI,
        HS, IP0, IP1, LE, LO, LR, LS, LT, MEMORY, MI, NE, PL, SP, TRAP, ZR,
    },
};

/// Writes every instruction as A64 instructions over the slots of the frame,
/// and each bulk move of linear memory through its default body.
impl Emitter for DpuMachine {
    fn register(&mut self, ty: Type) -> Register {
        self.names.register(ty)
    }

    fn label(&mut self) -> Label {
        self.names.label()
    }

    fn emit_label(&mut self, label: Label) -> Result<()> {
        self.text.labels.insert(label.0, self.text.ops.len());
        Ok(())
    }

    fn emit_jump(&mut self, to: Label) -> Result<()> {
        self.put(Op::B(Target::Label(to.0)))
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        self.read(Kind::of(condition.ty), A, condition)?;
        self.put(Op::Cbnz(condition.ty, A, Target::Label(to.0)))
    }

    fn emit_switch(
        &mut self,
        index: Register,
        targets: &[Label],
        default: Label,
    ) -> Result<()> {
        self.read(Kind::of(index.ty), A, index)?;
        for (k, label) in (0..).zip(targets) {
            self.constant(B, k)?;
            self.put(Op::Alu(Alu::Subs, Type::I64, ZR, A, B))?;
            self.put(Op::Bcond(EQ, Target::Label(label.0)))?;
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
        self.put(Op::Bl(Target::Record(record)))?;
        self.answers(results)
    }

    fn emit_call_indirect(
        &mut self,
        callee: Register,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let types = |registers: &[Register]| -> Vec<Type> {
            registers.iter().map(|each| each.ty).collect()
        };
        let signature = (types(arguments), types(results));
        let found = self.signatures.iter().position(|each| *each == signature);
        let table = found.unwrap_or(self.signatures.len());
        if found.is_none() {
            self.signatures.push(signature);
        }
        self.pass(arguments)?;
        // an ordinal past the records traps, and the table holds the offset
        // from the table to the entry of each record
        self.read(Kind::of(callee.ty), A, callee)?;
        self.constant(B, self.program.records.len().to_u64())?;
        self.put(Op::Alu(Alu::Subs, Type::I64, ZR, A, B))?;
        self.put(Op::Bcond(HS, Target::Trap))?;
        self.put(Op::Adr(IP0, Target::Table(table)))?;
        self.put(Op::Ldr(Kind::SwX, IP1, IP0, Offset::Reg(A, true)))?;
        self.put(Op::Alu(Alu::Add, Type::I64, IP0, IP0, IP1))?;
        self.put(Op::Blr(IP0))?;
        self.answers(results)
    }

    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        self.pass(values)?;
        self.epilogue()
    }

    fn emit_trap(&mut self) -> Result<()> {
        self.put(Op::Brk(TRAP))
    }

    fn emit_const(&mut self, to: Register, value: Value) -> Result<()> {
        self.constant(A, crate::bits(value))?;
        self.write(Kind::X, A, to)
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        self.read(Kind::X, A, from)?;
        self.write(Kind::X, A, to)
    }

    fn emit_select(
        &mut self,
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Result<()> {
        self.read(Kind::X, A, then)?;
        self.read(Kind::X, B, otherwise)?;
        self.read(Kind::of(condition.ty), C, condition)?;
        self.put(Op::Imm(Alu::Subs, condition.ty, ZR, C, 0))?;
        self.put(Op::Csel(Type::I64, A, A, B, NE))?;
        self.write(Kind::X, A, to)
    }

    fn emit_unary(
        &mut self,
        op: Unary,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let (ty, kind) = (from.ty, Kind::of(from.ty));
        if ty.float() {
            let op = match op {
                Unary::Abs => Fp1::Abs,
                Unary::Neg => Fp1::Neg,
                Unary::Sqrt => Fp1::Sqrt,
                Unary::Ceil => Fp1::Frintp,
                Unary::Floor => Fp1::Frintm,
                Unary::Trunc => Fp1::Frintz,
                Unary::Nearest => Fp1::Frintn,
                _ => return self::outside(op, ty),
            };
            self.read(kind, 0, from)?;
            self.put(Op::Fp1(op, ty, 0, 0))?;
            return self.write(kind, 0, to);
        }
        self.read(kind, A, from)?;
        match op {
            Unary::Clz => self.put(Op::Clz(ty, A, A))?,
            Unary::Ctz => {
                // a trailing count leads over the reversed bits
                self.put(Op::Rbit(ty, A, A))?;
                self.put(Op::Clz(ty, A, A))?;
            }
            Unary::Popcnt => {
                // the vector unit counts the ones of each byte and sums the
                // counts
                self.put(Op::Fmov(Type::F64, 0, A))?;
                self.put(Op::Cnt(0, 0))?;
                self.put(Op::Addv(0, 0))?;
                self.put(Op::Fmov(Type::I32, A, 0))?;
            }
            Unary::Eqz => {
                self.put(Op::Imm(Alu::Subs, ty, ZR, A, 0))?;
                self.flag(EQ)?;
            }
            Unary::Extend8S => self.put(Op::Sbfm(ty, A, A, 8))?,
            Unary::Extend16S => self.put(Op::Sbfm(ty, A, A, 16))?,
            Unary::Extend32S => self.put(Op::Sbfm(ty, A, A, 32))?,
            _ => return self::outside(op, ty),
        }
        self.write(Kind::X, A, to)
    }

    fn emit_binary(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let (ty, kind) = (a.ty, Kind::of(a.ty));
        if ty.float() {
            let op = match op {
                Binary::Add => Fp2::Add,
                Binary::Sub => Fp2::Sub,
                Binary::Mul => Fp2::Mul,
                Binary::Div => Fp2::Div,
                Binary::Min => Fp2::Min,
                Binary::Max => Fp2::Max,
                Binary::Copysign => return self.copysign(to, a, b),
                _ => return self::outside(op, ty),
            };
            self.read(kind, 0, a)?;
            self.read(kind, 1, b)?;
            self.put(Op::Fp2(op, ty, 0, 0, 1))?;
            return self.write(kind, 0, to);
        }
        self.read(kind, A, a)?;
        self.read(kind, B, b)?;
        let alu = match op {
            Binary::Add => Alu::Add,
            Binary::Sub => Alu::Sub,
            Binary::And => Alu::And,
            Binary::Or => Alu::Orr,
            Binary::Xor => Alu::Eor,
            Binary::Shl => Alu::Lslv,
            Binary::ShrS => Alu::Asrv,
            Binary::ShrU => Alu::Lsrv,
            Binary::Rotr => Alu::Rorv,
            Binary::Rotl => {
                // a left rotation rotates right by the negated count
                self.put(Op::Alu(Alu::Sub, ty, B, ZR, B))?;
                Alu::Rorv
            }
            Binary::Mul => {
                self.put(Op::Madd(ty, A, A, B, ZR))?;
                return self.write(Kind::X, A, to);
            }
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU => {
                // a zero divisor traps, and so does the quotient of the least
                // value by -1, whose remainder answers zero
                self.put(Op::Cbz(ty, B, Target::Trap))?;
                if op == Binary::DivS {
                    let past = self.label();
                    let least = if ty == Type::I64 { 1 << 63 } else { 1 << 31 };
                    self.constant(C, least)?;
                    self.put(Op::Alu(Alu::Subs, ty, ZR, A, C))?;
                    self.put(Op::Bcond(NE, Target::Label(past.0)))?;
                    self.put(Op::Imm(Alu::Adds, ty, ZR, B, 1))?;
                    self.put(Op::Bcond(EQ, Target::Trap))?;
                    self.emit_label(past)?;
                }
                let divide = match op {
                    Binary::DivS | Binary::RemS => Alu::Sdiv,
                    _ => Alu::Udiv,
                };
                if matches!(op, Binary::RemS | Binary::RemU) {
                    self.put(Op::Alu(divide, ty, C, A, B))?;
                    self.put(Op::Msub(ty, A, C, B, A))?;
                    return self.write(Kind::X, A, to);
                }
                divide
            }
            _ => return self::outside(op, ty),
        };
        self.put(Op::Alu(alu, ty, A, A, B))?;
        self.write(Kind::X, A, to)
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let (ty, kind) = (a.ty, Kind::of(a.ty));
        let cond = match (op, ty.float()) {
            (Compare::Eq, _) => EQ,
            (Compare::Ne, _) => NE,
            (Compare::LtS, false) => LT,
            (Compare::LtU, false) => LO,
            (Compare::GtS, false) => GT,
            (Compare::GtU, false) => HI,
            (Compare::LeS, false) => LE,
            (Compare::LeU, false) => LS,
            (Compare::GeS, false) => GE,
            (Compare::GeU, false) => HS,
            (Compare::Lt, true) => MI,
            (Compare::Gt, true) => GT,
            (Compare::Le, true) => LS,
            (Compare::Ge, true) => GE,
            _ => return self::outside(op, ty),
        };
        if ty.float() {
            self.read(kind, 0, a)?;
            self.read(kind, 1, b)?;
            self.put(Op::Fcmp(ty, 0, 1))?;
        } else {
            self.read(kind, A, a)?;
            self.read(kind, B, b)?;
            self.put(Op::Alu(Alu::Subs, ty, ZR, A, B))?;
        }
        self.flag(cond)?;
        self.write(Kind::X, A, to)
    }

    fn emit_convert(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let (into, out) = (Kind::of(to.ty), Kind::of(from.ty));
        match op {
            Convert::Wrap | Convert::ExtendU | Convert::Reinterpret => {
                // the low bytes of the slot hold the bits of the value
                let kind = match (into, out) {
                    (Kind::X | Kind::D, Kind::X | Kind::D) => Kind::X,
                    _ => Kind::W,
                };
                self.read(kind, A, from)?;
                self.write(Kind::X, A, to)
            }
            Convert::ExtendS => {
                self.read(Kind::SwX, A, from)?;
                self.write(Kind::X, A, to)
            }
            Convert::TruncS
            | Convert::TruncU
            | Convert::TruncSatS
            | Convert::TruncSatU => {
                let signed = matches!(op, Convert::TruncS | Convert::TruncSatS);
                self.read(out, 0, from)?;
                if matches!(op, Convert::TruncS | Convert::TruncU) {
                    // a trapping truncation traps at a NaN and outside the
                    // bounds of its integer
                    let k = 2 * usize::from(to.ty == Type::I64)
                        + usize::from(!signed);
                    let bounds = match from.ty {
                        Type::F64 => BOUNDS_F64[k].map(f64::to_bits),
                        _ => BOUNDS_F32[k].map(|bound| bound.to_bits().into()),
                    };
                    for (bound, cond) in bounds.into_iter().zip([LE, PL]) {
                        self.constant(A, bound)?;
                        self.put(Op::Fmov(from.ty, 1, A))?;
                        self.put(Op::Fcmp(from.ty, 0, 1))?;
                        self.put(Op::Bcond(cond, Target::Trap))?;
                    }
                }
                let op = if signed { Cvt::Fcvtzs } else { Cvt::Fcvtzu };
                self.put(Op::Cvt(op, to.ty, from.ty, A, 0))?;
                self.write(Kind::X, A, to)
            }
            Convert::FloatS | Convert::FloatU => {
                let op = match op {
                    Convert::FloatS => Cvt::Scvtf,
                    _ => Cvt::Ucvtf,
                };
                self.read(out, A, from)?;
                self.put(Op::Cvt(op, to.ty, from.ty, 0, A))?;
                self.write(into, 0, to)
            }
            Convert::Demote | Convert::Promote => {
                self.read(out, 0, from)?;
                self.put(Op::Fp1(Fp1::Fcvt, from.ty, 0, 0))?;
                self.write(into, 0, to)
            }
        }
    }

    fn emit_load(
        &mut self,
        to: Register,
        access: Access,
        signed: bool,
    ) -> Result<()> {
        let kind = match (access.bytes, signed, to.ty == Type::I64) {
            (Bytes::One, true, false) => Kind::SbW,
            (Bytes::One, true, true) => Kind::SbX,
            (Bytes::One, false, _) => Kind::B,
            (Bytes::Two, true, false) => Kind::ShW,
            (Bytes::Two, true, true) => Kind::ShX,
            (Bytes::Two, false, _) => Kind::H,
            (Bytes::Four, true, true) => Kind::SwX,
            (Bytes::Four, ..) => Kind::W,
            (Bytes::Eight, ..) => Kind::X,
        };
        self.address(access)?;
        if access.atomic {
            self.put(Op::Alu(Alu::Add, Type::I64, A, MEMORY, A))?;
            self.put(Op::Ldar(access.bytes, B, A))?;
            if signed {
                let bits = 8 * access.bytes.count();
                self.put(Op::Sbfm(to.ty, B, B, bits))?;
            }
        } else {
            self.put(Op::Ldr(kind, B, MEMORY, Offset::Reg(A, false)))?;
        }
        self.write(Kind::X, B, to)
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        self.address(access)?;
        self.read(Kind::X, B, from)?;
        if access.atomic {
            self.put(Op::Alu(Alu::Add, Type::I64, A, MEMORY, A))?;
            return self.put(Op::Stlr(access.bytes, B, A));
        }
        let kind = match access.bytes {
            Bytes::One => Kind::B,
            Bytes::Two => Kind::H,
            Bytes::Four => Kind::W,
            Bytes::Eight => Kind::X,
        };
        self.put(Op::Str(kind, B, MEMORY, Offset::Reg(A, false)))
    }

    fn emit_atomic(
        &mut self,
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    ) -> Result<()> {
        self.address(access)?;
        self.put(Op::Alu(Alu::Add, Type::I64, A, MEMORY, A))?;
        self.read(Kind::X, B, value)?;
        let op = match op {
            Atomic::Add => Update::Add,
            Atomic::Sub => {
                self.put(Op::Alu(Alu::Sub, Type::I64, B, ZR, B))?;
                Update::Add
            }
            Atomic::And => {
                self.put(Op::Alu(Alu::Orn, Type::I64, B, ZR, B))?;
                Update::Clr
            }
            Atomic::Or => Update::Set,
            Atomic::Xor => Update::Eor,
            Atomic::Swap => Update::Swp,
        };
        self.put(Op::Atomic(op, access.bytes, B, C, A))?;
        self.write(Kind::X, C, to)
    }

    fn emit_exchange(
        &mut self,
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    ) -> Result<()> {
        self.address(access)?;
        self.put(Op::Alu(Alu::Add, Type::I64, A, MEMORY, A))?;
        self.read(Kind::X, C, expected)?;
        self.read(Kind::X, B, replacement)?;
        self.put(Op::Cas(access.bytes, C, B, A))?;
        self.write(Kind::X, C, to)
    }

    fn emit_fence(&mut self) -> Result<()> {
        self.put(Op::Dmb)
    }

    fn emit_global_get(&mut self, to: Register, global: u32) -> Result<()> {
        let offset = self.global(global)?;
        self.access(true, Kind::X, A, GLOBALS, offset)?;
        self.write(Kind::X, A, to)
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        let offset = self.global(global)?;
        self.read(Kind::X, A, from)?;
        self.access(false, Kind::X, A, GLOBALS, offset)
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        self.constant(A, self.memory.len().to_u64() / PAGE)?;
        self.write(Kind::X, A, to)
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        // a growth by zero pages answers the size, and every other growth
        // answers all ones
        let kept = self.label();
        self.read(Kind::of(pages.ty), B, pages)?;
        self.constant(A, self.memory.len().to_u64() / PAGE)?;
        self.put(Op::Cbz(Type::I64, B, Target::Label(kept.0)))?;
        let ones = if to.ty == Type::I64 {
            u64::MAX
        } else {
            u32::MAX.into()
        };
        self.constant(A, ones)?;
        self.emit_label(kept)?;
        self.write(Kind::X, A, to)
    }
}

impl DpuMachine {
    /// Closes the open function of `record`: past the end of its body the
    /// record answers zeros, and the head of the function lays its frame and
    /// takes its parameters from the exchange area; every transfer lands on a
    /// label of the function.
    pub(crate) fn finish(&mut self, record: u32) -> Result<Function> {
        let source = self.program.records.get(record.to_usize());
        let (parameters, results) = source
            .map(|each| (each.parameters.clone(), each.results.len()))
            .unwrap_or_default();
        for k in 0..results.to_u64() {
            self.access(false, Kind::X, ZR, EXCHANGE, 8 * k)?;
        }
        self.epilogue()?;
        let body = take(&mut self.text.ops);
        for (k, &parameter) in (0..).zip(&parameters) {
            self.access(true, Kind::X, A, EXCHANGE, 8 * k)?;
            self.write(Kind::X, A, parameter)?;
        }
        let copies = take(&mut self.text.ops);
        let frame = 8 * u64::from(self.text.slots).next_multiple_of(2);
        let Some(frame) = frame.try_to_u32().filter(|&bytes| bytes < 1 << 24)
        else {
            bail!(
                Unsupported,
                "record {record} spans a frame of {frame} bytes"
            )
        };
        let head = [
            Op::Imm(Alu::Sub, Type::I64, SP, SP, 16),
            Op::Str(Kind::X, FP, SP, Offset::Imm(0)),
            Op::Str(Kind::X, LR, SP, Offset::Imm(1)),
            Op::Imm(Alu::Add, Type::I64, FP, SP, 0),
        ];
        let frame = [frame & !0xfff, frame & 0xfff].into_iter();
        let frame = frame.filter(|&imm| imm != 0);
        let frame = frame.map(|imm| Op::Imm(Alu::Sub, Type::I64, SP, SP, imm));
        let mut function = take(&mut self.text);
        function.ops = head.into_iter().chain(frame).chain(copies).collect();
        let shift = function.ops.len();
        function.ops.extend(body);
        function.labels.values_mut().for_each(|at| *at += shift);
        let mut ops = function.ops.iter().copied();
        let unplaced = ops.find_map(|mut op| match op.target().copied() {
            Some(Target::Label(label))
                if !function.labels.contains_key(&label) =>
            {
                Some(label)
            }
            _ => None,
        });
        if let Some(label) = unplaced {
            bail!(InvalidData, "label {label} lies outside record {record}")
        }
        Ok(function)
    }

    /// Writes `op` into the open function.
    fn put(&mut self, op: Op) -> Result<()> {
        self.text.ops.push(op);
        Ok(())
    }

    /// Writes `bits` into the general register `rd`: a `MOVZ` of the low
    /// sixteen bits, and a `MOVK` of each other sixteen bits holding a one.
    fn constant(&mut self, rd: u8, bits: u64) -> Result<()> {
        let [low, high] = [bits.low_half(), bits.high_half()];
        let halves = [low.low_half(), low.high_half(), high.low_half()];
        let halves = halves.into_iter().chain([high.high_half()]);
        for (hw, imm) in (0..).zip(halves) {
            match (hw, imm) {
                (0, _) => self.put(Op::Movz(rd, imm, hw))?,
                (_, 1..) => self.put(Op::Movk(rd, imm, hw))?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Writes the access of `kind` between `rt` and `rn` plus `offset` bytes,
    /// the offset in `x16` past the reach of an immediate.
    fn access(
        &mut self,
        load: bool,
        kind: Kind,
        rt: u8,
        rn: u8,
        offset: u64,
    ) -> Result<()> {
        let bytes = kind.bytes();
        let index = (offset / bytes).try_to_u16();
        let index =
            index.filter(|&index| index < 4096 && offset.is_multiple_of(bytes));
        let offset = match index {
            Some(index) => Offset::Imm(index),
            None => {
                self.constant(IP0, offset)?;
                Offset::Reg(IP0, false)
            }
        };
        let op = if load { Op::Ldr } else { Op::Str };
        self.put(op(kind, rt, rn, offset))
    }

    /// Reads the slot of `register` into `rt` as `kind`.
    fn read(&mut self, kind: Kind, rt: u8, register: Register) -> Result<()> {
        self.slot(true, kind, rt, register)
    }

    /// Writes `rt` as `kind` into the slot of `register`.
    fn write(&mut self, kind: Kind, rt: u8, register: Register) -> Result<()> {
        self.slot(false, kind, rt, register)
    }

    /// Writes the access of `kind` between `rt` and the slot of `register`.
    fn slot(
        &mut self,
        load: bool,
        kind: Kind,
        rt: u8,
        register: Register,
    ) -> Result<()> {
        let slots = register.index.saturating_add(1);
        self.text.slots = self.text.slots.max(slots);
        let offset = 8 * u64::from(register.index);
        self.access(load, kind, rt, SP, offset)
    }

    /// Writes the offset of `access` from the base of linear memory into
    /// `x9`.
    fn address(&mut self, access: Access) -> Result<()> {
        self.read(Kind::of(access.address.ty), A, access.address)?;
        if access.offset == 0 {
            return Ok(());
        }
        self.constant(B, access.offset)?;
        self.put(Op::Alu(Alu::Add, Type::I64, A, A, B))
    }

    /// Writes each value into its word of the exchange area.
    fn pass(&mut self, values: &[Register]) -> Result<()> {
        for (k, &value) in (0..).zip(values) {
            self.read(Kind::X, A, value)?;
            self.access(false, Kind::X, A, EXCHANGE, 8 * k)?;
        }
        Ok(())
    }

    /// Reads each answer from its word of the exchange area.
    fn answers(&mut self, results: &[Register]) -> Result<()> {
        for (k, &result) in (0..).zip(results) {
            self.access(true, Kind::X, A, EXCHANGE, 8 * k)?;
            self.write(Kind::X, A, result)?;
        }
        Ok(())
    }

    /// Writes the end of a function: the stack pointer back at the frame
    /// pointer, the saved frame pointer and link register, and the return.
    fn epilogue(&mut self) -> Result<()> {
        self.put(Op::Imm(Alu::Add, Type::I64, SP, FP, 0))?;
        self.access(true, Kind::X, FP, SP, 0)?;
        self.access(true, Kind::X, LR, SP, 8)?;
        self.put(Op::Imm(Alu::Add, Type::I64, SP, SP, 16))?;
        self.put(Op::Ret)
    }

    /// Writes into `x9` the `1` where the flags hold `cond` and the `0`
    /// elsewhere, as the `CSINC` of the zero register under the inverse
    /// condition.
    fn flag(&mut self, cond: u8) -> Result<()> {
        self.put(Op::Csinc(Type::I32, A, ZR, ZR, cond ^ 1))
    }

    /// Writes into `to` the bits of `a` under the sign of `b`.
    fn copysign(
        &mut self,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        self.read(Kind::X, A, a)?;
        self.read(Kind::X, B, b)?;
        self.constant(C, if ty == Type::F64 { 1 << 63 } else { 1 << 31 })?;
        self.put(Op::Alu(Alu::And, ty, B, B, C))?;
        self.put(Op::Alu(Alu::Bic, ty, A, A, C))?;
        self.put(Op::Alu(Alu::Orr, ty, A, A, B))?;
        self.write(Kind::X, A, to)
    }

    /// Answers the offset of `global` from the globals, or the stop of a
    /// global outside the program.
    fn global(&self, global: u32) -> Result<u64> {
        if global.to_usize() >= self.program.globals.len() {
            bail!(InvalidData, "global {global} lies outside the program")
        }
        Ok(8 * u64::from(global))
    }
}

/// Answers the `Unsupported` stop of `op` over `ty`.
fn outside(op: impl Debug, ty: Type) -> Result<()> {
    bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine")
}
