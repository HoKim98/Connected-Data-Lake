//! The Verilog spelling of every PolyASM instruction: each instruction writes
//! the arms of its clocks into the text of the open record.
//!
//! A value of 32 bits holds zero over the upper half of its cell, so every
//! operation whose bits pass the lower half writes them back to zero, and a
//! signed operation reads the sign of bit 31.

use ::alloc::{boxed::Box, vec, vec::Vec};

use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Compare, Convert, Label, Register, Type, Unary,
        Value,
    },
    machine::Emitter,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{ShortPrimitive, U64Primitive},
};

use crate::{
    VerilogMachine,
    consts::{FRAMES, TRAP},
    design::{
        Arm,
        Expr::{self, Const},
        Op, Place,
    },
};

/// Writes every instruction as the arms of its clocks, each bulk move of
/// linear memory through its default body.
impl Emitter for VerilogMachine {
    fn register(&mut self, ty: Type) -> Register {
        self.names.register(ty)
    }

    fn label(&mut self) -> Label {
        self.names.label()
    }

    fn emit_label(&mut self, label: Label) -> Result<()> {
        self.text.landings.insert(label.0, self.text.arms.len());
        Ok(())
    }

    fn emit_jump(&mut self, to: Label) -> Result<()> {
        let to = self.to(to);
        self.arm(Vec::new(), to)
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        let (condition, to) = (self.get(condition), self.to(to));
        self.arm(Vec::new(), Op::Cond.of([condition, to, self::step()]))
    }

    fn emit_switch(
        &mut self,
        index: Register,
        targets: &[Label],
        default: Label,
    ) -> Result<()> {
        let index = self.get(index);
        let mut next = self.to(default);
        for (k, &target) in targets.iter().enumerate().rev() {
            let hit = Op::Eq.of([index.clone(), Const(k.to_u64())]);
            next = Op::Cond.of([hit, self.to(target), next]);
        }
        self.arm(Vec::new(), next)
    }

    fn emit_call(
        &mut self,
        record: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let Some(callee) = self.program.records.get(record.to_usize()) else {
            bail!(InvalidInput, "record {record} lies outside the program")
        };
        // the arguments enter the parameters of the frame at `d + 1`
        let parameters: Vec<u32> =
            callee.parameters.iter().map(|each| each.index).collect();
        let mut writes = Vec::new();
        for (index, &argument) in parameters.into_iter().zip(arguments) {
            let value = self.get(argument);
            writes.push((self.cell(index, true), value));
        }
        let landing = self.label();
        writes.push((Place::Back(true), self.to(landing)));
        writes.push((Place::Depth, Op::Add.of([self::depth(), Const(1)])));
        // the call past the last frame traps
        let full = Op::Eq.of([self::depth(), Const(FRAMES - 1)]);
        let next =
            Op::Cond.of([full, Const(TRAP), Expr::Landing(record, None)]);
        self.arm(writes, next)?;
        self.emit_label(landing)?;
        if results.is_empty() {
            return Ok(());
        }
        let mut writes = Vec::new();
        for (k, &result) in (0..).zip(results) {
            let answer = Expr::Read(Place::Answer(k));
            writes.push((self.cell(result.index, false), answer));
        }
        self.arm(writes, self::step())
    }

    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        let values = values.iter().map(|&each| self.get(each)).collect();
        self.leave(values);
        Ok(())
    }

    fn emit_trap(&mut self) -> Result<()> {
        self.arm(Vec::new(), Const(TRAP))
    }

    fn emit_const(&mut self, to: Register, value: Value) -> Result<()> {
        self.set(to, Const(crate::design::bits(value)))
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        let from = self.get(from);
        self.set(to, from)
    }

    fn emit_select(
        &mut self,
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Result<()> {
        let operands =
            [self.get(condition), self.get(then), self.get(otherwise)];
        self.set(to, Op::Cond.of(operands))
    }

    fn emit_unary(
        &mut self,
        op: Unary,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let (ty, x) = (from.ty, self.get(from));
        let value = match (op, ty) {
            (Unary::Clz, Type::I32) => Op::Sub.of([Op::Clz.of([x]), Const(32)]),
            (Unary::Clz, Type::I64) => Op::Clz.of([x]),
            // bit 32 stops the count of a 32-bit zero at 32
            (Unary::Ctz, Type::I32) => {
                Op::Ctz.of([Op::Or.of([x, Const(1 << 32)])])
            }
            (Unary::Ctz, Type::I64) => Op::Ctz.of([x]),
            (Unary::Popcnt, Type::I32 | Type::I64) => Op::Popcnt.of([x]),
            (Unary::Eqz, Type::I32 | Type::I64) => Op::Eq.of([x, Const(0)]),
            (Unary::Extend8S, Type::I32 | Type::I64) => {
                self::wrap(ty, self::extend(x, 8))
            }
            (Unary::Extend16S, Type::I32 | Type::I64) => {
                self::wrap(ty, self::extend(x, 16))
            }
            (Unary::Extend32S, Type::I64) => self::extend(x, 32),
            _ => {
                bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine")
            }
        };
        self.set(to, value)
    }

    fn emit_binary(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        let bits = match ty {
            Type::I32 => 32,
            Type::I64 => 64,
            Type::F32 | Type::F64 => {
                bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine")
            }
        };
        let (x, y) = (self.get(a), self.get(b));
        let signed = |value| match ty {
            Type::I32 => self::extend(value, 32),
            _ => value,
        };
        // a count takes its low bits, and a rotation shifts the other way by
        // the rest of the width
        let count = Op::And.of([y.clone(), Const(bits - 1)]);
        let rest = Op::Sub.of([Const(bits), count.clone()]);
        let rest = Op::And.of([rest, Const(bits - 1)]);
        let value = match op {
            Binary::Add => self::wrap(ty, Op::Add.of([x, y])),
            Binary::Sub => self::wrap(ty, Op::Sub.of([x, y])),
            Binary::Mul => self::wrap(ty, Op::Mul.of([x, y])),
            Binary::And => Op::And.of([x, y]),
            Binary::Or => Op::Or.of([x, y]),
            Binary::Xor => Op::Xor.of([x, y]),
            Binary::Shl => self::wrap(ty, Op::Shl.of([x, count])),
            Binary::ShrS => self::wrap(ty, Op::ShrS.of([signed(x), count])),
            Binary::ShrU => Op::ShrU.of([x, count]),
            Binary::Rotl => {
                let (high, low) =
                    (Op::Shl.of([x.clone(), count]), Op::ShrU.of([x, rest]));
                self::wrap(ty, Op::Or.of([high, low]))
            }
            Binary::Rotr => {
                let (low, high) =
                    (Op::ShrU.of([x.clone(), count]), Op::Shl.of([x, rest]));
                self::wrap(ty, Op::Or.of([low, high]))
            }
            Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU => {
                // a zero divisor traps, and so does the quotient of the least
                // value by -1; the divisor 1 stands in for every divisor that
                // traps and for -1 under a remainder, whose answer is zero
                let (least, minus) =
                    (Const(1 << (bits - 1)), Const(u64::MAX >> (64 - bits)));
                let zero = Op::Eq.of([y.clone(), Const(0)]);
                let minus = Op::Eq.of([y.clone(), minus]);
                let trap = match op {
                    Binary::DivS => {
                        let overflow = Op::Eq.of([x.clone(), least]);
                        let overflow = Op::And.of([overflow, minus.clone()]);
                        Op::Or.of([zero.clone(), overflow])
                    }
                    _ => zero.clone(),
                };
                let one = match op {
                    Binary::RemS => Op::Or.of([zero, minus]),
                    _ => trap.clone(),
                };
                let divisor = Op::Cond.of([one, Const(1), y]);
                let value = match op {
                    Binary::DivU => Op::DivU.of([x, divisor]),
                    Binary::RemU => Op::RemU.of([x, divisor]),
                    Binary::DivS => Op::DivS.of([signed(x), signed(divisor)]),
                    _ => Op::RemS.of([signed(x), signed(divisor)]),
                };
                let place = self.cell(to.index, false);
                let next = Op::Cond.of([trap, Const(TRAP), self::step()]);
                return self.arm(vec![(place, self::wrap(ty, value))], next);
            }
            Binary::Div | Binary::Min | Binary::Max | Binary::Copysign => {
                bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine")
            }
        };
        self.set(to, value)
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let ty = a.ty;
        if ty.float() {
            bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine")
        }
        let (x, y) = (self.get(a), self.get(b));
        let (sx, sy) = match ty {
            Type::I32 => {
                (self::extend(x.clone(), 32), self::extend(y.clone(), 32))
            }
            _ => (x.clone(), y.clone()),
        };
        let not = |value| Op::Eq.of([value, Const(0)]);
        let value = match op {
            Compare::Eq => Op::Eq.of([x, y]),
            Compare::Ne => not(Op::Eq.of([x, y])),
            Compare::LtU => Op::LtU.of([x, y]),
            Compare::GtU => Op::LtU.of([y, x]),
            Compare::LeU => not(Op::LtU.of([y, x])),
            Compare::GeU => not(Op::LtU.of([x, y])),
            Compare::LtS => Op::LtS.of([sx, sy]),
            Compare::GtS => Op::LtS.of([sy, sx]),
            Compare::LeS => not(Op::LtS.of([sy, sx])),
            Compare::GeS => not(Op::LtS.of([sx, sy])),
            Compare::Lt | Compare::Gt | Compare::Le | Compare::Ge => {
                bail!(Unsupported, "{op:?} of {ty:?} lies outside this machine")
            }
        };
        self.set(to, value)
    }

    fn emit_convert(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let x = self.get(from);
        let value = match (op, to.ty, from.ty) {
            (Convert::Wrap, Type::I32, Type::I64) => self::wrap(Type::I32, x),
            (Convert::ExtendS, Type::I64, Type::I32) => self::extend(x, 32),
            (Convert::ExtendU, Type::I64, Type::I32) => x,
            (Convert::Reinterpret, ..) if to.ty.bytes() == from.ty.bytes() => x,
            _ => bail!(
                Unsupported,
                "{op:?} of {:?} into {:?} lies outside this machine",
                from.ty,
                to.ty
            ),
        };
        self.set(to, value)
    }

    fn emit_load(
        &mut self,
        to: Register,
        access: Access,
        signed: bool,
    ) -> Result<()> {
        let (at, bytes) = (self.address(&access), access.bytes.count());
        let mut value = self::load(&at, bytes);
        if signed && bytes < to.ty.bytes().count() {
            value =
                self::wrap(to.ty, self::extend(value, 8 * u64::from(bytes)));
        }
        let writes = vec![(self.cell(to.index, false), value)];
        self.arm(writes, self::aligned(at, bytes, access.atomic))
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        let (at, value) = (self.address(&access), self.get(from));
        let bytes = access.bytes.count();
        let writes = self::store(&at, bytes, &value);
        self.arm(writes, self::aligned(at, bytes, access.atomic))
    }

    fn emit_atomic(
        &mut self,
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    ) -> Result<()> {
        let (at, bytes) = (self.address(&access), access.bytes.count());
        let (old, value) = (self::load(&at, bytes), self.get(value));
        let new = match op {
            Atomic::Add => Op::Add.of([old.clone(), value]),
            Atomic::Sub => Op::Sub.of([old.clone(), value]),
            Atomic::And => Op::And.of([old.clone(), value]),
            Atomic::Or => Op::Or.of([old.clone(), value]),
            Atomic::Xor => Op::Xor.of([old.clone(), value]),
            Atomic::Swap => value,
        };
        let mut writes = self::store(&at, bytes, &new);
        writes.push((self.cell(to.index, false), old));
        self.arm(writes, self::aligned(at, bytes, true))
    }

    fn emit_exchange(
        &mut self,
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    ) -> Result<()> {
        let (at, bytes) = (self.address(&access), access.bytes.count());
        let (expected, replacement) =
            (self.get(expected), self.get(replacement));
        let old = self::load(&at, bytes);
        // the expected value compares over the bytes of the access
        let mask = Const(u64::MAX >> (64 - 8 * u32::from(bytes)));
        let same = Op::Eq.of([old.clone(), Op::And.of([expected, mask])]);
        let new = Op::Cond.of([same, replacement, old.clone()]);
        let mut writes = self::store(&at, bytes, &new);
        writes.push((self.cell(to.index, false), old));
        self.arm(writes, self::aligned(at, bytes, true))
    }

    fn emit_fence(&mut self) -> Result<()> {
        // each arm makes its accesses in the order of the arms
        Ok(())
    }

    fn emit_global_get(&mut self, to: Register, global: u32) -> Result<()> {
        let global = self.global(global)?;
        self.set(to, Expr::Read(global))
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        let (global, from) = (self.global(global)?, self.get(from));
        self.arm(vec![(global, from)], self::step())
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        self.set(to, Const(self.program.pages))
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        // linear memory keeps its size: zero pages answer the size, and every
        // other count answers all ones
        let (pages, size) = (self.get(pages), Const(self.program.pages));
        let ones =
            Const(u64::MAX >> (64 - 8 * u32::from(to.ty.bytes().count())));
        self.set(to, Op::Cond.of([pages, ones, size]))
    }
}

impl VerilogMachine {
    /// Answers the place of the register `index` of the frame at `d`, or at
    /// `d + 1` where `up` holds, which the frame of the open record spans from
    /// here.
    fn cell(&mut self, index: u32, up: bool) -> Place {
        self.text.cells = self.text.cells.max(index.saturating_add(1));
        Place::Register(index, up)
    }

    /// Answers the value `register` holds.
    fn get(&mut self, register: Register) -> Expr {
        Expr::Read(self.cell(register.index, false))
    }

    /// Answers the arm `label` marks in the open record.
    fn to(&mut self, label: Label) -> Expr {
        self.text.named.insert(label.0);
        Expr::Landing(self.open.unwrap_or_default(), Some(label.0))
    }

    /// Writes one arm of `writes` that moves on to `next`.
    fn arm(&mut self, writes: Vec<(Place, Expr)>, next: Expr) -> Result<()> {
        self.text.arms.push(Arm { writes, next });
        Ok(())
    }

    /// Writes `value` into `to` in one arm.
    fn set(&mut self, to: Register, value: Expr) -> Result<()> {
        let place = self.cell(to.index, false);
        self.arm(vec![(place, value)], self::step())
    }

    /// Writes the arm that answers `values` and returns to the arm the frame
    /// holds, one frame down.
    pub(crate) fn leave(&mut self, values: Vec<Expr>) {
        let answers = (0..)
            .zip(values)
            .map(|(k, value)| (Place::Answer(k), value));
        let mut writes: Vec<_> = answers.collect();
        writes.push((Place::Depth, Op::Sub.of([self::depth(), Const(1)])));
        let next = Expr::Read(Place::Back(false));
        self.text.arms.push(Arm { writes, next });
    }

    /// Answers the address `access` reaches.
    fn address(&mut self, access: &Access) -> Expr {
        let address = self.get(access.address);
        match access.offset {
            0 => address,
            offset => Op::Add.of([address, Const(offset)]),
        }
    }

    /// Answers the place of `global`.
    fn global(&self, global: u32) -> Result<Place> {
        if global.to_usize() >= self.program.globals.len() {
            bail!(InvalidData, "global {global} lies past the end")
        }
        Ok(Place::Global(global))
    }
}

/// Answers the arm after an access of `bytes` bytes at `at`: the trap for an
/// atomic access off its alignment, and the next arm elsewhere.
fn aligned(at: Expr, bytes: u8, atomic: bool) -> Expr {
    if !atomic || bytes == 1 {
        return self::step();
    }
    let off = Op::And.of([at, Const(u64::from(bytes) - 1)]);
    Op::Cond.of([off, Const(TRAP), self::step()])
}

/// Answers the place of the byte of linear memory `k` bytes past `at`.
fn byte(at: &Expr, k: u8) -> Place {
    let at = match k {
        0 => at.clone(),
        k => Op::Add.of([at.clone(), Const(k.into())]),
    };
    Place::Memory(Box::new(at))
}

/// Answers the depth of the frame of the run.
const fn depth() -> Expr {
    Expr::Read(Place::Depth)
}

/// Answers `value` with the sign of its low `bits` bits over the rest.
fn extend(value: Expr, bits: u64) -> Expr {
    let shift = Const(64 - bits);
    Op::ShrS.of([Op::Shl.of([value, shift.clone()]), shift])
}

/// Answers the `bytes` bytes of linear memory from `at`, the lowest first.
fn load(at: &Expr, bytes: u8) -> Expr {
    let mut value = Expr::Read(self::byte(at, 0));
    for k in 1..bytes {
        let byte = Expr::Read(self::byte(at, k));
        let byte = Op::Shl.of([byte, Const(8 * u64::from(k))]);
        value = Op::Or.of([value, byte]);
    }
    value
}

/// Answers the arm after this one.
fn step() -> Expr {
    Op::Add.of([Expr::Read(Place::Pc), Const(1)])
}

/// Answers the writes of the `bytes` low bytes of `value` from `at`.
fn store(at: &Expr, bytes: u8, value: &Expr) -> Vec<(Place, Expr)> {
    let byte = |k: u8| match k {
        0 => value.clone(),
        k => Op::ShrU.of([value.clone(), Const(8 * u64::from(k))]),
    };
    (0..bytes).map(|k| (self::byte(at, k), byte(k))).collect()
}

/// Answers `value` with zero over the upper half for the 32-bit `ty`.
fn wrap(ty: Type, value: Expr) -> Expr {
    match ty {
        Type::I32 | Type::F32 => Op::And.of([value, Const(0xffff_ffff)]),
        Type::I64 | Type::F64 => value,
    }
}
