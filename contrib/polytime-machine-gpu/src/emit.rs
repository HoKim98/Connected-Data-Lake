//! The PTX spelling of every PolyASM instruction: each instruction writes its
//! lines into the open function, and each bulk copy and fill, `Map`, `Zip`,
//! `Axpy` and `Gemm` writes the function of its site, which the lanes of the
//! block share.

use ::alloc::{vec, vec::Vec};
use ::core::{iter::once, mem::take};
use ::polytime_core::{
    Result,
    ir::{
        Access, Atomic, Binary, Bytes, Compare, Convert, Gemm, Label, Matrix,
        Register, Type, Unary, Value,
    },
    machine::Emitter,
};
use ::wasm_direct_core::{
    error::bail,
    primitive::{Primitive, ShortPrimitive, U64Primitive},
};

use crate::{
    GpuMachine, Text,
    consts::{BOUNDS_F32, BOUNDS_F64, GLOBALS, MEMORY, OPERANDS, TASK},
    ptx::{
        Arg, At, Cmp, Function, Kind, Line, Name, Op, Reg, Round, Space, Ty,
    },
};

/// Writes every instruction as PTX lines, each bulk copy and fill, `Map`,
/// `Zip`, `Axpy` and `Gemm` as a site, and `Reduce`, `Dot`, `Softmax` and
/// `Exp` through their default bodies.
impl Emitter for GpuMachine {
    fn register(&mut self, ty: Type) -> Register {
        self.names.register(ty)
    }

    fn label(&mut self) -> Label {
        self.names.label()
    }

    fn emit_label(&mut self, label: Label) -> Result<()> {
        self.put(Line::Label(label.0))
    }

    fn emit_jump(&mut self, to: Label) -> Result<()> {
        self.put(Line::Bra {
            when: None,
            to: to.0,
        })
    }

    fn emit_branch(&mut self, condition: Register, to: Label) -> Result<()> {
        let flag = self.flag(condition)?;
        self.put(Line::Bra {
            when: Some((flag, true)),
            to: to.0,
        })
    }

    fn emit_switch(
        &mut self,
        index: Register,
        targets: &[Label],
        default: Label,
    ) -> Result<()> {
        if targets.is_empty() {
            return self.emit_jump(default);
        }
        let index = self.reg(index);
        let count = Arg::Imm(targets.len().to_u64());
        let ty = index.kind.int(false);
        let past = self.predicate(Cmp::Ge, ty, index.into(), count)?;
        self.put(Line::Bra {
            when: Some((past, true)),
            to: default.0,
        })?;
        let index = self.narrow(index)?;
        let targets = targets.iter().map(|each| each.0).collect();
        self.put(Line::Brx { index, targets })
    }

    fn emit_call(
        &mut self,
        record: u32,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let args = self.regs(arguments).into_iter().map(Arg::from).collect();
        let results = self.regs(results);
        self.put(Line::Call {
            to: Name::Record(record),
            args,
            results,
        })
    }

    fn emit_call_indirect(
        &mut self,
        callee: Register,
        arguments: &[Register],
        results: &[Register],
    ) -> Result<()> {
        let (callee, arguments) = (self.reg(callee), self.regs(arguments));
        let results = self.regs(results);
        let kinds = |regs: &[Reg]| regs.iter().map(|each| each.kind).collect();
        let signature = (callee.kind, kinds(&arguments), kinds(&results));
        if !self.signatures.contains(&signature) {
            self.signatures.push(signature.clone());
        }
        let ordinal =
            self.signatures.iter().position(|each| *each == signature);
        let ordinal = u32::from_usize_or_max(ordinal.unwrap_or_default());
        let args = once(callee).chain(arguments).map(Arg::from).collect();
        self.put(Line::Call {
            to: Name::Indirect(ordinal),
            args,
            results,
        })
    }

    fn emit_return(&mut self, values: &[Register]) -> Result<()> {
        let values = self.regs(values);
        self.put(Line::Ret(values))
    }

    fn emit_trap(&mut self) -> Result<()> {
        self.put(Line::call(Name::Stop, Vec::new()))
    }

    fn emit_const(&mut self, to: Register, value: Value) -> Result<()> {
        let to = self.reg(to);
        self.alu(Op::Mov, to.kind.word(), to, [Arg::Imm(crate::bits(value))])
    }

    fn emit_move(&mut self, to: Register, from: Register) -> Result<()> {
        let (to, from) = (self.reg(to), self.reg(from));
        self.alu(Op::Mov, to.kind.word(), to, [from.into()])
    }

    fn emit_select(
        &mut self,
        to: Register,
        condition: Register,
        then: Register,
        otherwise: Register,
    ) -> Result<()> {
        let flag = self.flag(condition)?;
        let (to, then) = (self.reg(to), self.reg(then));
        let args = [then.into(), self.reg(otherwise).into(), flag.into()];
        self.alu(Op::Selp, to.kind.word(), to, args)
    }

    fn emit_unary(
        &mut self,
        op: Unary,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let (to, mut x) = (self.reg(to), self.reg(from));
        let (kind, word, whole) = (x.kind, x.kind.word(), x.kind.whole());
        let sign = 1 << (kind.bits() - 1);
        match (op, whole.float()) {
            (Unary::Clz | Unary::Ctz | Unary::Popcnt, false) => {
                // a trailing count leads over the reversed bits, and every
                // count answers 32 bits
                if op == Unary::Ctz {
                    let reversed = self.fresh(kind);
                    self.alu(Op::Brev, word, reversed, [x.into()])?;
                    x = reversed;
                }
                let count = match to.kind {
                    Kind::B32 => to,
                    _ => self.fresh(Kind::B32),
                };
                let op = if op == Unary::Popcnt {
                    Op::Popc
                } else {
                    Op::Clz
                };
                self.alu(op, word, count, [x.into()])?;
                if count == to {
                    return Ok(());
                }
                self.alu(
                    Op::Cvt(Ty::U32, Round::Exact),
                    Ty::U64,
                    to,
                    [count.into()],
                )
            }
            (Unary::Eqz, false) => {
                let flag =
                    self.predicate(Cmp::Eq, word, x.into(), Arg::Imm(0))?;
                self.answer(to, flag)
            }
            (Unary::Extend8S | Unary::Extend16S | Unary::Extend32S, false) => {
                let narrow = match op {
                    Unary::Extend8S => Ty::S8,
                    Unary::Extend16S => Ty::S16,
                    _ => Ty::S32,
                };
                let op = Op::Cvt(narrow, Round::Exact);
                self.alu(op, kind.int(true), to, [x.into()])
            }
            (Unary::Abs, true) => {
                self.alu(Op::And, word, to, [x.into(), Arg::Imm(sign - 1)])
            }
            (Unary::Neg, true) => {
                self.alu(Op::Xor, word, to, [x.into(), Arg::Imm(sign)])
            }
            (Unary::Sqrt, true) => self.alu(Op::Sqrt, whole, to, [x.into()]),
            (
                Unary::Ceil | Unary::Floor | Unary::Trunc | Unary::Nearest,
                true,
            ) => {
                let round = match op {
                    Unary::Ceil => Round::Rpi,
                    Unary::Floor => Round::Rmi,
                    Unary::Trunc => Round::Rzi,
                    _ => Round::Rni,
                };
                self.alu(Op::Cvt(whole, round), whole, to, [x.into()])
            }
            _ => bail!(
                Unsupported,
                "{op:?} of {kind:?} lies outside this machine"
            ),
        }
    }

    fn emit_binary(
        &mut self,
        op: Binary,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let (to, x, y) = (self.reg(to), self.reg(a), self.reg(b));
        let (kind, word, whole) = (x.kind, x.kind.word(), x.kind.whole());
        let (signed, unsigned) = (kind.int(true), kind.int(false));
        let pair = [x.into(), y.into()];
        match (op, whole.float()) {
            (Binary::Add, true) => self.alu(Op::Add, whole, to, pair),
            (Binary::Sub, true) => self.alu(Op::Sub, whole, to, pair),
            (Binary::Mul, true) => self.alu(Op::Mul, whole, to, pair),
            (Binary::Div, true) => self.alu(Op::Div, whole, to, pair),
            (Binary::Copysign, true) => {
                self.alu(Op::Copysign, whole, to, [y.into(), x.into()])
            }
            (Binary::Min | Binary::Max, true) => {
                // a NaN on either side answers the sum of the two, a NaN
                let (pick, sum) = (self.fresh(kind), self.fresh(kind));
                let op = if op == Binary::Min { Op::Min } else { Op::Max };
                self.alu(op, whole, pick, pair)?;
                self.alu(Op::Add, whole, sum, pair)?;
                let nan =
                    self.predicate(Cmp::Nan, whole, x.into(), y.into())?;
                let args = [sum.into(), pick.into(), nan.into()];
                self.alu(Op::Selp, whole, to, args)
            }
            (Binary::Add, false) => self.alu(Op::Add, unsigned, to, pair),
            (Binary::Sub, false) => self.alu(Op::Sub, unsigned, to, pair),
            (Binary::Mul, false) => self.alu(Op::Mul, unsigned, to, pair),
            (Binary::And, false) => self.alu(Op::And, word, to, pair),
            (Binary::Or, false) => self.alu(Op::Or, word, to, pair),
            (Binary::Xor, false) => self.alu(Op::Xor, word, to, pair),
            (Binary::Shl | Binary::ShrS | Binary::ShrU, false) => {
                let count = self.count(y)?;
                let (op, ty) = match op {
                    Binary::Shl => (Op::Shl, word),
                    Binary::ShrS => (Op::Shr, signed),
                    _ => (Op::Shr, unsigned),
                };
                self.alu(op, ty, to, [x.into(), count.into()])
            }
            (Binary::Rotl | Binary::Rotr, false) => {
                // a rotation shifts one way by the count and the other way
                // by the rest of the width
                let negated = self.fresh(kind);
                self.alu(Op::Neg, signed, negated, [y.into()])?;
                let (count, rest) = (self.count(y)?, self.count(negated)?);
                let (left, right) = match op {
                    Binary::Rotl => (count, rest),
                    _ => (rest, count),
                };
                let (high, low) = (self.fresh(kind), self.fresh(kind));
                self.alu(Op::Shl, word, high, [x.into(), left.into()])?;
                self.alu(Op::Shr, unsigned, low, [x.into(), right.into()])?;
                self.alu(Op::Or, word, to, [high.into(), low.into()])
            }
            (
                Binary::DivS | Binary::DivU | Binary::RemS | Binary::RemU,
                false,
            ) => {
                // a zero divisor traps, and so does the quotient of the least
                // value by -1; the remainder by -1 divides by 1
                let zero =
                    self.predicate(Cmp::Eq, word, y.into(), Arg::Imm(0))?;
                self.stop_where(zero, true)?;
                let minus = Arg::Imm(u64::MAX >> (64 - kind.bits()));
                match op {
                    Binary::DivS => {
                        let minus =
                            self.predicate(Cmp::Eq, word, y.into(), minus)?;
                        let least = Arg::Imm(1 << (kind.bits() - 1));
                        let least =
                            self.predicate(Cmp::Eq, word, x.into(), least)?;
                        self.alu(
                            Op::And,
                            Ty::Pred,
                            least,
                            [least.into(), minus.into()],
                        )?;
                        self.stop_where(least, true)?;
                        self.alu(Op::Div, signed, to, pair)
                    }
                    Binary::RemS => {
                        let minus =
                            self.predicate(Cmp::Eq, word, y.into(), minus)?;
                        let divisor = self.fresh(kind);
                        let args = [Arg::Imm(1), y.into(), minus.into()];
                        self.alu(Op::Selp, word, divisor, args)?;
                        self.alu(
                            Op::Rem,
                            signed,
                            to,
                            [x.into(), divisor.into()],
                        )
                    }
                    Binary::DivU => self.alu(Op::Div, unsigned, to, pair),
                    _ => self.alu(Op::Rem, unsigned, to, pair),
                }
            }
            _ => bail!(
                Unsupported,
                "{op:?} of {kind:?} lies outside this machine"
            ),
        }
    }

    fn emit_compare(
        &mut self,
        op: Compare,
        to: Register,
        a: Register,
        b: Register,
    ) -> Result<()> {
        let (to, x, y) = (self.reg(to), self.reg(a), self.reg(b));
        let (whole, signed, unsigned) =
            (x.kind.whole(), x.kind.int(true), x.kind.int(false));
        let (cmp, ty) = match op {
            Compare::Eq => (Cmp::Eq, whole),
            Compare::Ne => (Cmp::Ne, whole),
            Compare::LtS => (Cmp::Lt, signed),
            Compare::LtU => (Cmp::Lt, unsigned),
            Compare::GtS => (Cmp::Gt, signed),
            Compare::GtU => (Cmp::Gt, unsigned),
            Compare::LeS => (Cmp::Le, signed),
            Compare::LeU => (Cmp::Le, unsigned),
            Compare::GeS => (Cmp::Ge, signed),
            Compare::GeU => (Cmp::Ge, unsigned),
            Compare::Lt => (Cmp::Lt, whole),
            Compare::Gt => (Cmp::Gt, whole),
            Compare::Le => (Cmp::Le, whole),
            Compare::Ge => (Cmp::Ge, whole),
        };
        let flag = self.predicate(cmp, ty, x.into(), y.into())?;
        self.answer(to, flag)
    }

    fn emit_convert(
        &mut self,
        op: Convert,
        to: Register,
        from: Register,
    ) -> Result<()> {
        let (to, x) = (self.reg(to), self.reg(from));
        let (into, out) = (to.kind, x.kind);
        let (ty, from, round) = match op {
            Convert::Wrap => (Ty::U32, Ty::U64, Round::Exact),
            Convert::ExtendS => (Ty::S64, Ty::S32, Round::Exact),
            Convert::ExtendU => (Ty::U64, Ty::U32, Round::Exact),
            Convert::TruncS | Convert::TruncSatS => {
                (into.int(true), out.whole(), Round::Rzi)
            }
            Convert::TruncU | Convert::TruncSatU => {
                (into.int(false), out.whole(), Round::Rzi)
            }
            Convert::FloatS => (into.whole(), out.int(true), Round::Rn),
            Convert::FloatU => (into.whole(), out.int(false), Round::Rn),
            Convert::Demote => (Ty::F32, Ty::F64, Round::Rn),
            Convert::Promote => (Ty::F64, Ty::F32, Round::Exact),
            Convert::Reinterpret => {
                return self.alu(Op::Mov, into.word(), to, [x.into()]);
            }
        };
        if matches!(op, Convert::TruncS | Convert::TruncU) {
            // a trapping truncation traps outside the bounds of its integer
            let k = 2 * usize::from(into == Kind::B64)
                + usize::from(op == Convert::TruncU);
            let [lower, upper] = match out {
                Kind::F32 => BOUNDS_F32[k].map(|x| u64::from(x.to_bits())),
                _ => BOUNDS_F64[k].map(f64::to_bits),
            };
            let (lower, upper) =
                (self.constant(out, lower)?, self.constant(out, upper)?);
            let inside =
                self.predicate(Cmp::Gt, from, x.into(), lower.into())?;
            let below =
                self.predicate(Cmp::Lt, from, x.into(), upper.into())?;
            let pair = [inside.into(), below.into()];
            self.alu(Op::And, Ty::Pred, inside, pair)?;
            self.stop_where(inside, false)?;
        }
        self.alu(Op::Cvt(from, round), ty, to, [x.into()])
    }

    fn emit_load(
        &mut self,
        to: Register,
        access: Access,
        signed: bool,
    ) -> Result<()> {
        let to = self.reg(to);
        let ty = self::ty(access.bytes, to.kind, signed);
        if access.atomic {
            let at = self.ordered(access)?;
            return self.put(Line::Load {
                space: Space::Ordered,
                ty,
                to,
                at,
            });
        }
        let at = self.address(access)?;
        let line = Line::Load {
            space: Space::Global,
            ty,
            to,
            at: At::Reg(at, 0),
        };
        self.access(at, access.bytes, line, |machine| {
            // the bytes gather from the lowest up
            let whole = to.kind.integer();
            let value = machine.constant(whole, 0)?;
            let byte = machine.fresh(whole);
            for k in 0..u64::from(access.bytes.count()) {
                machine.put(Line::Load {
                    space: Space::Global,
                    ty: Ty::U8,
                    to: byte,
                    at: At::Reg(at, k),
                })?;
                let shift = [byte.into(), Arg::Imm(8 * k)];
                machine.alu(Op::Shl, whole.word(), byte, shift)?;
                let pair = [value.into(), byte.into()];
                machine.alu(Op::Or, whole.word(), value, pair)?;
            }
            if ty.signed() {
                let op = Op::Cvt(ty, Round::Exact);
                machine.alu(op, whole.int(true), value, [value.into()])?;
            }
            machine.alu(Op::Mov, whole.word(), to, [value.into()])
        })
    }

    fn emit_store(&mut self, from: Register, access: Access) -> Result<()> {
        let from = self.reg(from);
        let ty = self::ty(access.bytes, from.kind, false);
        if access.atomic {
            let at = self.ordered(access)?;
            return self.put(Line::Store {
                space: Space::Ordered,
                ty,
                at,
                from,
            });
        }
        let at = self.address(access)?;
        let line = Line::Store {
            space: Space::Global,
            ty,
            at: At::Reg(at, 0),
            from,
        };
        self.access(at, access.bytes, line, |machine| {
            // the bytes scatter from the lowest up
            let whole = from.kind.integer();
            let byte = machine.fresh(whole);
            for k in 0..u64::from(access.bytes.count()) {
                let shift = [from.into(), Arg::Imm(8 * k)];
                machine.alu(Op::Shr, whole.word(), byte, shift)?;
                machine.put(Line::Store {
                    space: Space::Global,
                    ty: Ty::U8,
                    at: At::Reg(at, k),
                    from: byte,
                })?;
            }
            Ok(())
        })
    }

    fn emit_atomic(
        &mut self,
        op: Atomic,
        to: Register,
        access: Access,
        value: Register,
    ) -> Result<()> {
        let (to, value) = (self.reg(to), self.reg(value));
        let (kind, ty) = (to.kind, self::ty(access.bytes, to.kind, false));
        // thread 0 alone runs the record, so the ordered read and write make
        // one atomic update
        let (at, old) = (self.ordered(access)?, self.fresh(kind));
        self.put(Line::Load {
            space: Space::Ordered,
            ty,
            to: old,
            at,
        })?;
        let update = match op {
            Atomic::Add => Some((Op::Add, kind.int(false))),
            Atomic::Sub => Some((Op::Sub, kind.int(false))),
            Atomic::And => Some((Op::And, kind.word())),
            Atomic::Or => Some((Op::Or, kind.word())),
            Atomic::Xor => Some((Op::Xor, kind.word())),
            Atomic::Swap => None,
        };
        let mut new = value;
        if let Some((op, ty)) = update {
            new = self.fresh(kind);
            self.alu(op, ty, new, [old.into(), value.into()])?;
        }
        self.put(Line::Store {
            space: Space::Ordered,
            ty,
            at,
            from: new,
        })?;
        self.alu(Op::Mov, kind.word(), to, [old.into()])
    }

    fn emit_exchange(
        &mut self,
        to: Register,
        access: Access,
        expected: Register,
        replacement: Register,
    ) -> Result<()> {
        let (to, expected) = (self.reg(to), self.reg(expected));
        let replacement = self.reg(replacement);
        let (kind, ty) = (to.kind, self::ty(access.bytes, to.kind, false));
        let (at, old) = (self.ordered(access)?, self.fresh(kind));
        self.put(Line::Load {
            space: Space::Ordered,
            ty,
            to: old,
            at,
        })?;
        // the expected value compares over the bytes of the access
        let (narrow, new) = (self.fresh(kind), self.fresh(kind));
        let mask = u64::MAX >> (64 - 8 * u32::from(access.bytes.count()));
        let args = [expected.into(), Arg::Imm(mask)];
        self.alu(Op::And, kind.word(), narrow, args)?;
        let same =
            self.predicate(Cmp::Eq, kind.word(), old.into(), narrow.into())?;
        let args = [replacement.into(), old.into(), same.into()];
        self.alu(Op::Selp, kind.word(), new, args)?;
        self.put(Line::Store {
            space: Space::Ordered,
            ty,
            at,
            from: new,
        })?;
        self.alu(Op::Mov, kind.word(), to, [old.into()])
    }

    fn emit_fence(&mut self) -> Result<()> {
        self.put(Line::Fence)
    }

    fn emit_global_get(&mut self, to: Register, global: u32) -> Result<()> {
        let (to, at) = (self.reg(to), self.global(global)?);
        let ty = to.kind.whole();
        self.put(Line::Load {
            space: Space::Global,
            ty,
            to,
            at,
        })
    }

    fn emit_global_set(&mut self, global: u32, from: Register) -> Result<()> {
        let (from, at) = (self.reg(from), self.global(global)?);
        let ty = from.kind.whole();
        self.put(Line::Store {
            space: Space::Global,
            ty,
            at,
            from,
        })
    }

    fn emit_memory_size(&mut self, to: Register) -> Result<()> {
        let to = self.reg(to);
        let pages = Arg::Imm(self.program.pages);
        self.alu(Op::Mov, to.kind.word(), to, [pages])
    }

    fn emit_memory_grow(
        &mut self,
        to: Register,
        pages: Register,
    ) -> Result<()> {
        // linear memory keeps its size: zero pages answer the size, and every
        // other count answers all ones
        let (to, grown) = (self.reg(to), self.reg(pages));
        let zero = Arg::Imm(0);
        let kept =
            self.predicate(Cmp::Eq, grown.kind.word(), grown.into(), zero)?;
        let pages = Arg::Imm(self.program.pages);
        let ones = Arg::Imm(u64::MAX >> (64 - to.kind.bits()));
        self.alu(Op::Selp, to.kind.word(), to, [pages, ones, kept.into()])
    }

    fn emit_memory_copy(
        &mut self,
        to: Register,
        from: Register,
        length: Register,
    ) -> Result<()> {
        let operands = [to, from, length];
        self.site(
            &operands,
            |machine| {
                // thread 0 copies from the last byte where the target lies
                // above an overlapping source
                let parallel =
                    machine.apart(&[(to, from)], length, Bytes::One)?;
                let back = machine.register(Type::I32);
                machine.emit_compare(Compare::GtU, back, to, from)?;
                Ok((length, parallel, Some(back)))
            },
            |machine, turn| {
                let source = machine.cell(from, turn, Bytes::One)?;
                let (target, byte) = (
                    machine.cell(to, turn, Bytes::One)?,
                    machine.register(Type::I32),
                );
                machine.emit_load(byte, self::at(source, Bytes::One), false)?;
                machine.emit_store(byte, self::at(target, Bytes::One))
            },
        )
    }

    fn emit_memory_fill(
        &mut self,
        to: Register,
        value: Register,
        length: Register,
    ) -> Result<()> {
        let operands = [to, value, length];
        self.site(
            &operands,
            |machine| {
                // a fill reads zero ranges
                let parallel = machine.number(Type::I32, 1)?;
                Ok((length, parallel, None))
            },
            |machine, turn| {
                let target = machine.cell(to, turn, Bytes::One)?;
                machine.emit_store(value, self::at(target, Bytes::One))
            },
        )
    }

    fn emit_map(
        &mut self,
        op: Unary,
        element: Type,
        to: Register,
        from: Register,
        count: Register,
    ) -> Result<()> {
        let bytes = element.bytes();
        self.site(
            &[to, from, count],
            |machine| {
                let parallel = machine.apart(&[(to, from)], count, bytes)?;
                Ok((count, parallel, None))
            },
            |machine, turn| {
                let source = machine.cell(from, turn, bytes)?;
                let (target, item) =
                    (machine.cell(to, turn, bytes)?, machine.register(element));
                machine.emit_load(item, self::at(source, bytes), false)?;
                machine.emit_unary(op, item, item)?;
                machine.emit_store(item, self::at(target, bytes))
            },
        )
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
        let bytes = element.bytes();
        self.site(
            &[to, a, b, count],
            |machine| {
                // thread 0 takes the turns of a division in order, so the
                // first turn that traps stops the rest
                let parallel = match op {
                    Binary::DivS
                    | Binary::DivU
                    | Binary::RemS
                    | Binary::RemU => machine.number(Type::I32, 0)?,
                    _ => machine.apart(&[(to, a), (to, b)], count, bytes)?,
                };
                Ok((count, parallel, None))
            },
            |machine, turn| {
                let (left, right) = (
                    machine.cell(a, turn, bytes)?,
                    machine.cell(b, turn, bytes)?,
                );
                let target = machine.cell(to, turn, bytes)?;
                let (x, y) =
                    (machine.register(element), machine.register(element));
                machine.emit_load(x, self::at(left, bytes), false)?;
                machine.emit_load(y, self::at(right, bytes), false)?;
                machine.emit_binary(op, x, x, y)?;
                machine.emit_store(x, self::at(target, bytes))
            },
        )
    }

    fn emit_axpy(
        &mut self,
        alpha: Register,
        x: Register,
        y: Register,
        count: Register,
    ) -> Result<()> {
        let (element, bytes) = (alpha.ty, alpha.ty.bytes());
        self.site(
            &[alpha, x, y, count],
            |machine| {
                let parallel = machine.apart(&[(y, x)], count, bytes)?;
                Ok((count, parallel, None))
            },
            |machine, turn| {
                let (source, target) = (
                    machine.cell(x, turn, bytes)?,
                    machine.cell(y, turn, bytes)?,
                );
                let (item, sum) =
                    (machine.register(element), machine.register(element));
                machine.emit_load(item, self::at(source, bytes), false)?;
                machine.emit_load(sum, self::at(target, bytes), false)?;
                machine.emit_binary(Binary::Mul, item, item, alpha)?;
                machine.emit_binary(Binary::Add, sum, sum, item)?;
                machine.emit_store(sum, self::at(target, bytes))
            },
        )
    }

    fn emit_gemm(&mut self, gemm: &Gemm) -> Result<()> {
        let Gemm {
            element,
            rows,
            columns,
            depth,
            a,
            b,
            c,
        } = *gemm;
        let (ty, bytes) = (rows.ty, element.bytes());
        let operands = [
            rows, columns, depth, a.address, a.stride, b.address, b.stride,
            c.address, c.stride,
        ];
        self.site(
            &operands,
            |machine| {
                // the lanes share the cells of `c` where its span lies apart
                // from the spans of `a` and `b`
                let cells = machine.register(ty);
                machine.emit_binary(Binary::Mul, cells, rows, columns)?;
                let parallel = machine.number(Type::I32, 1)?;
                let [start, end] = machine.span(c, rows, columns, bytes)?;
                for (matrix, lines, across) in
                    [(a, rows, depth), (b, depth, columns)]
                {
                    let [first, past] =
                        machine.span(matrix, lines, across, bytes)?;
                    let below = machine.register(Type::I32);
                    let above = machine.register(Type::I32);
                    machine.emit_compare(Compare::LeU, below, end, first)?;
                    machine.emit_compare(Compare::LeU, above, past, start)?;
                    machine.emit_binary(Binary::Or, below, below, above)?;
                    machine.emit_binary(
                        Binary::And,
                        parallel,
                        parallel,
                        below,
                    )?;
                }
                Ok((cells, parallel, None))
            },
            |machine, cell| {
                // the cell at row `cell / columns` and column `cell % columns`
                // sums its products over the depth
                let (row, column) =
                    (machine.register(ty), machine.register(ty));
                let [r, k, n, j] =
                    [row, cell, columns, column].map(|each| machine.reg(each));
                let unsigned = k.kind.int(false);
                machine.alu(Op::Div, unsigned, r, [k.into(), n.into()])?;
                machine.alu(Op::Rem, unsigned, j, [k.into(), n.into()])?;
                let line = machine.register(ty);
                machine.emit_binary(Binary::Mul, line, row, a.stride)?;
                let across = machine.cell(a.address, line, bytes)?;
                let down = machine.cell(b.address, column, bytes)?;
                machine.emit_binary(Binary::Mul, line, row, c.stride)?;
                machine.emit_binary(Binary::Add, line, line, column)?;
                let target = machine.cell(c.address, line, bytes)?;
                let step = machine.number(ty, bytes.count().into())?;
                machine.emit_binary(Binary::Mul, line, b.stride, step)?;
                let (left, one) =
                    (machine.register(ty), machine.number(ty, 1)?);
                machine.emit_move(left, depth)?;
                let sum = machine.number(element, 0)?;
                let (x, y) =
                    (machine.register(element), machine.register(element));
                let (done, top, end) = (
                    machine.register(Type::I32),
                    machine.label(),
                    machine.label(),
                );
                machine.emit_label(top)?;
                machine.emit_unary(Unary::Eqz, done, left)?;
                machine.emit_branch(done, end)?;
                machine.emit_load(x, self::at(across, bytes), false)?;
                machine.emit_load(y, self::at(down, bytes), false)?;
                machine.emit_binary(Binary::Mul, x, x, y)?;
                machine.emit_binary(Binary::Add, sum, sum, x)?;
                machine.emit_binary(Binary::Add, across, across, step)?;
                machine.emit_binary(Binary::Add, down, down, line)?;
                machine.emit_binary(Binary::Sub, left, left, one)?;
                machine.emit_jump(top)?;
                machine.emit_label(end)?;
                machine.emit_store(sum, self::at(target, bytes))
            },
        )
    }
}

impl GpuMachine {
    /// Answers the register holding `register`, which the open function
    /// names from here.
    pub(crate) fn reg(&mut self, register: Register) -> Reg {
        let reg = Reg::from(register);
        self.text.function.regs.insert(reg);
        reg
    }

    /// Answers the registers holding `registers`.
    fn regs(&mut self, registers: &[Register]) -> Vec<Reg> {
        registers.iter().map(|&each| self.reg(each)).collect()
    }

    /// Answers a fresh register of `kind`, numbered with the fresh registers
    /// of the open record.
    fn fresh(&mut self, kind: Kind) -> Reg {
        let index = self.names.register(Type::I32).index;
        let reg = Reg { kind, index };
        self.text.function.regs.insert(reg);
        reg
    }

    /// Writes `line` into the open function.
    pub(crate) fn put(&mut self, line: Line) -> Result<()> {
        self.text.function.lines.push(line);
        Ok(())
    }

    /// Writes the operation `op` of `ty` over `args` into `to`.
    fn alu<const N: usize>(
        &mut self,
        op: Op,
        ty: Ty,
        to: Reg,
        args: [Arg; N],
    ) -> Result<()> {
        self.put(Line::alu(op, ty, to, args))
    }

    /// Writes `bits` into a fresh register of `kind` and answers the register.
    pub(crate) fn constant(&mut self, kind: Kind, bits: u64) -> Result<Reg> {
        let to = self.fresh(kind);
        self.alu(Op::Mov, kind.word(), to, [Arg::Imm(bits)])?;
        Ok(to)
    }

    /// Writes the address of linear memory into a fresh register and answers
    /// the register.
    pub(crate) fn base(&mut self) -> Result<Reg> {
        let base = self.fresh(Kind::B64);
        self.put(Line::Load {
            space: Space::Shared,
            ty: Ty::B64,
            to: base,
            at: At::Shared(MEMORY),
        })?;
        Ok(base)
    }

    /// Answers the open function, the trap at its end once a branch names
    /// it.
    pub(crate) fn finish(&mut self) -> Function {
        let Text {
            mut function, trap, ..
        } = take(&mut self.text);
        if let Some(trap) = trap {
            let stop = Line::call(Name::Stop, Vec::new());
            function.lines.extend([
                Line::Label(trap),
                stop,
                Line::Ret(Vec::new()),
            ]);
        }
        function
    }

    /// Writes the comparison `cmp` of `a` and `b` as `ty` into a fresh
    /// predicate and answers the predicate.
    fn predicate(&mut self, cmp: Cmp, ty: Ty, a: Arg, b: Arg) -> Result<Reg> {
        let flag = self.fresh(Kind::Pred);
        self.alu(Op::Setp(cmp), ty, flag, [a, b])?;
        Ok(flag)
    }

    /// Answers a fresh predicate that holds where `condition` holds a value
    /// other than zero.
    fn flag(&mut self, condition: Register) -> Result<Reg> {
        let condition = self.reg(condition);
        let ty = condition.kind.word();
        self.predicate(Cmp::Ne, ty, condition.into(), Arg::Imm(0))
    }

    /// Writes one into `to` where `flag` holds and zero elsewhere.
    fn answer(&mut self, to: Reg, flag: Reg) -> Result<()> {
        let args = [Arg::Imm(1), Arg::Imm(0), flag.into()];
        self.alu(Op::Selp, to.kind.word(), to, args)
    }

    /// Answers a 32-bit register holding the low half of `reg`.
    fn narrow(&mut self, reg: Reg) -> Result<Reg> {
        if reg.kind != Kind::B64 {
            return Ok(reg);
        }
        let narrow = self.fresh(Kind::B32);
        let op = Op::Cvt(Ty::U64, Round::Exact);
        self.alu(op, Ty::U32, narrow, [reg.into()])?;
        Ok(narrow)
    }

    /// Answers a 32-bit register holding the count of a shift by `count`:
    /// its bits below the width.
    fn count(&mut self, count: Reg) -> Result<Reg> {
        let masked = self.fresh(count.kind);
        let width = Arg::Imm(u64::from(count.kind.bits() - 1));
        let word = count.kind.word();
        self.alu(Op::And, word, masked, [count.into(), width])?;
        self.narrow(masked)
    }

    /// Transfers to the trap of the open function where `flag` holds
    /// `holds`.
    fn stop_where(&mut self, flag: Reg, holds: bool) -> Result<()> {
        let to = *self.text.trap.get_or_insert_with(|| self.names.label().0);
        self.put(Line::Bra {
            when: Some((flag, holds)),
            to,
        })
    }

    /// Writes into a fresh register the address in global memory `access`
    /// reaches and answers the register.
    fn address(&mut self, access: Access) -> Result<Reg> {
        let (base, address) = (self.text.memory, self.reg(access.address));
        let at = self.fresh(Kind::B64);
        let mut from = address;
        if address.kind == Kind::B32 {
            let op = Op::Cvt(Ty::U32, Round::Exact);
            self.alu(op, Ty::U64, at, [address.into()])?;
            from = at;
        }
        self.alu(Op::Add, Ty::U64, at, [from.into(), base.into()])?;
        if access.offset != 0 {
            let offset = Arg::Imm(access.offset);
            self.alu(Op::Add, Ty::U64, at, [at.into(), offset])?;
        }
        Ok(at)
    }

    /// Answers a fresh predicate comparing with `cmp` the bits of `at` below
    /// the alignment of `bytes` to zero.
    fn alignment(&mut self, at: Reg, bytes: Bytes, cmp: Cmp) -> Result<Reg> {
        let off = self.fresh(Kind::B64);
        let mask = Arg::Imm(u64::from(bytes.count()) - 1);
        self.alu(Op::And, Ty::B64, off, [at.into(), mask])?;
        self.predicate(cmp, Ty::B64, off.into(), Arg::Imm(0))
    }

    /// Answers the address `access` reaches after a fence, where the access
    /// keeps its alignment and the guest traps elsewhere.
    fn ordered(&mut self, access: Access) -> Result<At> {
        let at = self.address(access)?;
        let off = self.alignment(at, access.bytes, Cmp::Ne)?;
        self.stop_where(off, true)?;
        self.put(Line::Fence)?;
        Ok(At::Reg(at, 0))
    }

    /// Writes `line`, an access of `bytes` bytes at `at`, where `at` keeps
    /// the alignment of its bytes, and `bytewise` elsewhere.
    fn access(
        &mut self,
        at: Reg,
        bytes: Bytes,
        line: Line,
        bytewise: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        if bytes == Bytes::One {
            return self.put(line);
        }
        let (aligned, end) = (self.label().0, self.label().0);
        let flag = self.alignment(at, bytes, Cmp::Eq)?;
        self.put(Line::Bra {
            when: Some((flag, true)),
            to: aligned,
        })?;
        bytewise(self)?;
        self.put(Line::Bra {
            when: None,
            to: end,
        })?;
        self.put(Line::Label(aligned))?;
        self.put(line)?;
        self.put(Line::Label(end))
    }

    /// Writes the address of the globals into a fresh register and answers
    /// the address of `global`.
    fn global(&mut self, global: u32) -> Result<At> {
        if global.to_usize() >= self.program.globals.len() {
            bail!(InvalidData, "global {global} lies past the end")
        }
        let globals = self.fresh(Kind::B64);
        self.put(Line::Load {
            space: Space::Shared,
            ty: Ty::B64,
            to: globals,
            at: At::Shared(GLOBALS),
        })?;
        Ok(At::Reg(globals, 8 * u64::from(global)))
    }

    /// Writes a site over `operands`. The function of the site reads the
    /// operands back from the shared array, takes from `order` its count of
    /// turns, a register holding one where the lanes take the turns in
    /// strides, and one holding one where thread 0 takes them from the last,
    /// and writes each turn through `turn`. Thread 0 shares the operands and
    /// the site, and runs the site on its own lane between two barriers.
    fn site(
        &mut self,
        operands: &[Register],
        order: impl FnOnce(
            &mut Self,
        )
            -> Result<(Register, Register, Option<Register>)>,
        turn: impl FnOnce(&mut Self, Register) -> Result<()>,
    ) -> Result<()> {
        let record = take(&mut self.text);
        let (lane, lanes) =
            (self.register(Type::I32), self.register(Type::I32));
        self.text.function.parameters = vec![self.reg(lane), self.reg(lanes)];
        self.text.memory = self.base()?;
        for (at, &operand) in (OPERANDS..).step_by(8).zip(operands) {
            let to = self.reg(operand);
            let (ty, at) = (to.kind.whole(), At::Shared(at));
            self.put(Line::Load {
                space: Space::Shared,
                ty,
                to,
                at,
            })?;
        }
        let (count, parallel, back) = order(self)?;
        let ty = count.ty;
        let (cursor, stride) = (self.register(ty), self.register(ty));
        let (past, strided, next, done) = (
            self.register(Type::I32),
            self.label(),
            self.label(),
            self.label(),
        );
        self.emit_branch(parallel, strided)?;
        // in order, every lane apart from thread 0 leaves at once
        self.emit_branch(lane, done)?;
        self.emit_const(cursor, crate::value(ty, 0))?;
        self.emit_const(stride, crate::value(ty, 1))?;
        if let Some(back) = back {
            let (last, minus) = (self.register(ty), self.number(ty, u64::MAX)?);
            self.emit_binary(Binary::Add, last, count, minus)?;
            self.emit_select(cursor, back, last, cursor)?;
            self.emit_select(stride, back, minus, stride)?;
        }
        self.emit_jump(next)?;
        self.emit_label(strided)?;
        self.widen(cursor, lane)?;
        self.widen(stride, lanes)?;
        self.emit_label(next)?;
        self.emit_compare(Compare::GeU, past, cursor, count)?;
        self.emit_branch(past, done)?;
        turn(self, cursor)?;
        self.emit_binary(Binary::Add, cursor, cursor, stride)?;
        self.emit_jump(next)?;
        self.emit_label(done)?;
        self.emit_return(&[])?;
        let function = self.finish();
        self.text = record;
        self.sites.push(function);
        let site = u32::from_usize_or_max(self.sites.len());
        for (at, &operand) in (OPERANDS..).step_by(8).zip(operands) {
            let from = self.reg(operand);
            let (ty, at) = (from.kind.whole(), At::Shared(at));
            self.put(Line::Store {
                space: Space::Shared,
                ty,
                at,
                from,
            })?;
        }
        let task = self.constant(Kind::B64, site.into())?;
        self.put(Line::Store {
            space: Space::Shared,
            ty: Ty::B64,
            at: At::Shared(TASK),
            from: task,
        })?;
        let (lane, lanes) =
            (self.constant(Kind::B32, 0)?, self.fresh(Kind::B32));
        self.alu(Op::Mov, Ty::U32, lanes, [Arg::Ntid])?;
        self.put(Line::Barrier)?;
        let args = vec![lane.into(), lanes.into()];
        self.put(Line::call(Name::Site(site), args))?;
        self.put(Line::Barrier)
    }

    /// Writes into a fresh register one where the range of `count` elements
    /// of `bytes` bytes from the first register of each pair lies apart
    /// from the range from the second or starts with it, at 64 bits.
    fn apart(
        &mut self,
        pairs: &[(Register, Register)],
        count: Register,
        bytes: Bytes,
    ) -> Result<Register> {
        let length = self.wide(count)?;
        let step = self.number(Type::I64, bytes.count().into())?;
        self.emit_binary(Binary::Mul, length, length, step)?;
        let all = self.number(Type::I32, 1)?;
        for &(written, read) in pairs {
            let (ahead, behind) = (self.wide(written)?, self.wide(read)?);
            let distance = self.register(Type::I64);
            self.emit_binary(Binary::Sub, distance, ahead, behind)?;
            self.emit_binary(Binary::Sub, behind, behind, ahead)?;
            let (apart, also) =
                (self.register(Type::I32), self.register(Type::I32));
            self.emit_compare(Compare::GeU, apart, distance, length)?;
            self.emit_compare(Compare::GeU, also, behind, length)?;
            self.emit_binary(Binary::And, apart, apart, also)?;
            self.emit_unary(Unary::Eqz, also, distance)?;
            self.emit_binary(Binary::Or, apart, apart, also)?;
            self.emit_binary(Binary::And, all, all, apart)?;
        }
        Ok(all)
    }

    /// Writes into two fresh registers the first byte of `matrix` and a byte
    /// at or past its end at 64 bits, for `lines` lines of `across` elements
    /// of `bytes` bytes.
    fn span(
        &mut self,
        matrix: Matrix,
        lines: Register,
        across: Register,
        bytes: Bytes,
    ) -> Result<[Register; 2]> {
        let (start, end) = (self.wide(matrix.address)?, self.wide(lines)?);
        let stride = self.wide(matrix.stride)?;
        self.emit_binary(Binary::Mul, end, end, stride)?;
        let across = self.wide(across)?;
        self.emit_binary(Binary::Add, end, end, across)?;
        let step = self.number(Type::I64, bytes.count().into())?;
        self.emit_binary(Binary::Mul, end, end, step)?;
        self.emit_binary(Binary::Add, end, end, start)?;
        Ok([start, end])
    }

    /// Writes into a fresh register the address `turn` elements of `bytes`
    /// bytes past `start` and answers the register.
    fn cell(
        &mut self,
        start: Register,
        turn: Register,
        bytes: Bytes,
    ) -> Result<Register> {
        let (step, at) = (
            self.number(start.ty, bytes.count().into())?,
            self.register(start.ty),
        );
        self.emit_binary(Binary::Mul, at, turn, step)?;
        self.emit_binary(Binary::Add, at, at, start)?;
        Ok(at)
    }

    /// Writes the low bits of `n` into a fresh register of `ty` and answers
    /// the register.
    fn number(&mut self, ty: Type, n: u64) -> Result<Register> {
        let to = self.register(ty);
        self.emit_const(to, crate::value(ty, n))?;
        Ok(to)
    }

    /// Writes `from` into a fresh 64-bit register and answers the register.
    fn wide(&mut self, from: Register) -> Result<Register> {
        let to = self.register(Type::I64);
        self.widen(to, from)?;
        Ok(to)
    }

    /// Writes `from` into `to`, widened with zero bits where `to` spans more.
    fn widen(&mut self, to: Register, from: Register) -> Result<()> {
        if to.ty == from.ty {
            self.emit_move(to, from)
        } else {
            self.emit_convert(Convert::ExtendU, to, from)
        }
    }
}

/// Answers the access of one element of `bytes` bytes at `address`.
const fn at(address: Register, bytes: Bytes) -> Access {
    Access {
        address,
        offset: 0,
        bytes,
        atomic: false,
    }
}

/// Answers the type of an access of `bytes` bytes into or from a register of
/// `kind`, signed where `signed` holds and the access spans fewer bits than
/// the register.
fn ty(bytes: Bytes, kind: Kind, signed: bool) -> Ty {
    let signed = signed && 8 * u32::from(bytes.count()) < kind.bits();
    match (bytes, kind) {
        (Bytes::Four, Kind::F32) => Ty::F32,
        (Bytes::Eight, Kind::F64) => Ty::F64,
        (Bytes::One, _) if signed => Ty::S8,
        (Bytes::One, _) => Ty::U8,
        (Bytes::Two, _) if signed => Ty::S16,
        (Bytes::Two, _) => Ty::U16,
        (Bytes::Four, _) if signed => Ty::S32,
        (Bytes::Four, _) => Ty::U32,
        (Bytes::Eight, _) => Ty::U64,
    }
}
